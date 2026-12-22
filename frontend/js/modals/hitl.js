/* Proxsynth HITL Approval Gate UI — header trigger + top-right drawer with
   Pending/History tabs (History shows CONSUMED/EXPIRED/APPROVED/DENIED decisions). */
(function () {
  if (window.proxsynthHitl) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.currentProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }

  var approvals = [];
  var recent = [];
  var open = false;
  var historyMode = false;
  var seen = {};
  var wrap = null;
  var pollTimer = null;


  function ensureWrap() {
    if (wrap) return wrap;
    wrap = el("div", { id: "hitlApprovalMount" });
    document.body.appendChild(wrap);
    return wrap;
  }

  function ensureHeaderMount() {
    var host = document.getElementById("headerRightControls") || document.querySelector("header > div:last-child") || document.querySelector("header");
    if (!host) return null;
    var mount = document.getElementById("hitlHeaderMount");
    if (!mount) {
      mount = el("span", { id: "hitlHeaderMount", style: { display: "inline-flex", alignItems: "center" } });
      // Right-side header control group, next to the Intercept toggle.
      host.insertBefore(mount, host.firstChild);
    } else if (mount.parentNode !== host) {
      host.insertBefore(mount, host.firstChild);
    }
    return mount;
  }

  function fetchPending() {
    return api("/api/hitl/approvals?status=PENDING&limit=50").then(function (res) {
      if (!res.ok) return null;
      return res.json();
    }).then(function (data) {
      if (!data) return;
      var list = data.approvals || [];
      list.forEach(function (a) {
        if (!seen[a.request_id]) {
          seen[a.request_id] = true;
          toast("HITL Approval Required",
            String(a.action_type || "high-risk action") + " -> " + String(a.target || "unknown") + " (request " + String(a.request_id).slice(0, 8) + "). Open the approval drawer.",
            "warning");
        }
      });
      approvals = list;
      render();
    }).catch(function () { });
  }

  function fetchRecent() {
    return api("/api/hitl/approvals?limit=30").then(function (res) {
      if (!res.ok) return null;
      return res.json();
    }).then(function (data) {
      if (!data) return;
      recent = data.approvals || [];
      render();
    }).catch(function () { });
  }

  function poll() {
    fetchPending();
    fetchRecent();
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
      toast("HITL decision failed", e && e.message ? e.message : String(e), "error");
    });
  }

  function statusTone(status) {
    var s = String(status || "").toUpperCase();
    if (s === "CONSUMED") return "var(--ds-agent)";
    if (s === "EXPIRED") return "var(--ds-ink-dim)";
    if (s === "APPROVED") return "var(--ds-verified)";
    if (s === "DENIED") return "var(--ds-confirmed)";
    return "var(--ds-potential)";
  }

  function statusSummary(a) {
    var bits = [];
    if (a.status) bits.push(String(a.status).toUpperCase());
    if (a.decided_at) bits.push("decided " + String(a.decided_at).replace("T", " ").slice(0, 19));
    if (a.consumed_at) bits.push("consumed " + String(a.consumed_at).replace("T", " ").slice(0, 19));
    if (a.expires_at) bits.push("expires " + String(a.expires_at).replace("T", " ").slice(0, 19));
    return bits.join(" | ");
  }

  function renderDecisionCard(a, interactive) {
    var card = el("div", { style: { padding: "9px", borderRadius: "8px", border: "1px solid var(--ds-line)", background: "var(--ds-void)", marginBottom: "8px" } });
    var top = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "5px", alignItems: "center", marginBottom: "5px" } });
    top.appendChild(el("span", { style: { padding: "1px 6px", borderRadius: "5px", background: "var(--ds-confirmed-wash)", color: interactive ? "var(--ds-confirmed)" : statusTone(a.status), fontWeight: "700", fontSize: "10px", border: "1px solid " + (interactive ? "var(--ds-confirmed)" : statusTone(a.status)) }, text: interactive ? (a.risk_level || "HIGH") : String(a.status || "PENDING").toUpperCase() }));
    top.appendChild(el("span", { style: { fontWeight: "700" }, text: a.action_type || "action" }));
    top.appendChild(el("span", { style: { color: "var(--ds-ink-dim)" }, text: "project: " + (a.project || "default") }));
    card.appendChild(top);
    card.appendChild(el("div", { style: { color: "var(--ds-ink)", wordBreak: "break-word", marginBottom: "3px" }, text: "Target: " + (a.target || "-") }));
    card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: "3px" }, text: statusSummary(a) }));
    if (a.campaign_id) card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: "3px" }, text: "campaign: " + a.campaign_id }));
    if (a.details && Object.keys(a.details).length) {
      card.appendChild(el("pre", { style: { margin: "0 0 6px", padding: "5px 6px", borderRadius: "5px", background: "var(--ds-sunken)", color: "var(--ds-ink-dim)", fontSize: "10px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "90px", overflow: "auto" }, text: JSON.stringify(a.details, null, 2) }));
    }
    card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: interactive ? "5px" : "0" }, text: "request_id: " + a.request_id + " | requested_by: " + (a.requested_by || "agent") + (a.decided_by ? " | decided_by: " + a.decided_by : "") }));
    if (a.reason) card.appendChild(el("div", { style: { color: "var(--ds-ink-dim)", fontSize: "10px", marginBottom: interactive ? "5px" : "0" }, text: "reason: " + a.reason }));
    if (interactive) {
      var reason = el("input", { id: "hitlReason_" + a.request_id, type: "text", placeholder: "Decision reason (optional)...", style: { width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "5px 7px", fontFamily: "var(--ds-mono)", fontSize: "10px", marginBottom: "6px" } });
      card.appendChild(reason);
      var row = el("div", { style: { display: "flex", gap: "6px" } });
      row.appendChild(el("button", { class: "ds-btn ds-btn--primary", style: { fontSize: "10px", padding: "4px 9px" }, text: "Approve", onclick: function () { decide(a.request_id, "APPROVED"); } }));
      row.appendChild(el("button", { class: "ds-btn ds-btn--danger", style: { fontSize: "10px", padding: "4px 9px" }, text: "Deny", onclick: function () { decide(a.request_id, "DENIED"); } }));
      card.appendChild(row);
    } else {
      // Show decision/consumption/expiry times for history verification.
      var timeline = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "4px", marginTop: "5px", fontSize: "9px", color: "var(--ds-ink-mute)" } });
      ["created_at", "decided_at", "consumed_at", "expires_at"].forEach(function (k) {
        if (!a[k]) return;
        timeline.appendChild(el("span", { style: { padding: "1px 5px", borderRadius: "4px", border: "1px solid var(--ds-line)", background: "var(--ds-overlay)" }, text: k.replace("_at", "") + ": " + String(a[k]).replace("T", " ").slice(0, 19) }));
      });
      card.appendChild(timeline);
    }
    return card;
  }

  function render() {
    var mount = ensureHeaderMount();
    var proj = currentProject();
    var visible = approvals.filter(function (a) { return proj === "ALL" || !a.project || a.project === proj; });
    var count = visible.length;

    // Header trigger button (replaces old bottom-left floating FAB that covered the sidebar footer).
    if (mount) {
      clear(mount);
      var active = count > 0;
      var btn = el("button", {
        id: "hitlApprovalFab",
        type: "button",
        class: "ds-btn" + (open ? " ds-btn--primary" : "") + (active ? " ds-pill ds-pill--potential" : ""),
        title: "Human-in-the-Loop approval queue (click to open; History shows CONSUMED/EXPIRED/APPROVED/DENIED)",
        style: { display: "inline-flex", alignItems: "center", gap: "5px", padding: "5px 9px", fontSize: "11px", fontWeight: "700" },
        onclick: function () { open = !open; render(); if (open) poll(); },
      });
      btn.appendChild(document.createTextNode("HITL"));
      if (active) {
        btn.appendChild(el("span", {
          style: { padding: "0 5px", borderRadius: "999px", background: "var(--ds-potential)", color: "#1a1205", fontSize: "10px", fontWeight: "700" },
          text: String(count),
        }));
      }
      mount.appendChild(btn);
    }

    var wrapEl = ensureWrap();
    clear(wrapEl);
    if (!open) return;

    var drawer = el("div", {
      id: "hitlApprovalDrawer", role: "dialog", "aria-label": "HITL Approval Queue & History",
      style: {
        position: "fixed", top: "56px", right: "16px", zIndex: "10001",
        width: "min(440px, calc(100vw - 24px))", maxHeight: "calc(100vh - 72px)", overflowY: "auto",
        background: "var(--ds-raised)", color: "var(--ds-ink)", border: "1px solid var(--ds-line-strong)",
        borderRadius: "12px", padding: "12px", fontFamily: "var(--ds-mono)", fontSize: "11px",
        boxShadow: "var(--ds-shadow-pop)",
      },
    });
    var head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px", gap: "6px" } });
    head.appendChild(el("div", { style: { fontWeight: "700", fontSize: "12px" }, text: "HITL Approval Queue" }));
    var tabs = el("div", { style: { display: "inline-flex", gap: "4px" } });
    tabs.appendChild(el("button", {
      type: "button", class: "ds-btn" + (!historyMode ? " ds-btn--primary" : ""), style: { fontSize: "10px", padding: "3px 7px" },
      text: "Pending (" + count + ")", onclick: function () { historyMode = false; render(); },
    }));
    tabs.appendChild(el("button", {
      type: "button", class: "ds-btn" + (historyMode ? " ds-btn--primary" : ""), style: { fontSize: "10px", padding: "3px 7px" },
      text: "History (" + recent.length + ")", onclick: function () { historyMode = true; fetchRecent(); render(); },
    }));
    head.appendChild(tabs);
    head.appendChild(el("button", { class: "ds-btn", text: "\u2715", style: { padding: "3px 7px" }, onclick: function () { open = false; render(); } }));
    drawer.appendChild(head);

    if (!historyMode) {
      if (!count) {
        drawer.appendChild(el("div", { style: { color: "var(--ds-ink-dim)", padding: "8px 0" }, text: "No pending high-risk actions. OT writes, live AD ACL changes and exploit/destructive CLI commands pause here for operator approval." }));
      }
      visible.forEach(function (a) { drawer.appendChild(renderDecisionCard(a, true)); });
    } else {
      var history = recent.filter(function (a) { return proj === "ALL" || !a.project || a.project === proj; });
      if (!history.length) {
        drawer.appendChild(el("div", { style: { color: "var(--ds-ink-dim)", padding: "8px 0" }, text: "No approval decisions recorded yet." }));
      }
      history.forEach(function (a) { drawer.appendChild(renderDecisionCard(a, false)); });
    }
    wrapEl.appendChild(drawer);
  }

  function init() {
    ensureWrap();
    ensureHeaderMount();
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
  window.addEventListener("proxsynth-project-changed", function () { if (open) poll(); render(); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(init, 500); });
  // Header may be rendered slightly after DOMContentLoaded in slow loads.
  var bootRetries = 0;
  var bootTimer = setInterval(function () {
    bootRetries += 1;
    if (ensureHeaderMount()) { render(); if (bootRetries > 3) clearInterval(bootTimer); }
    else if (bootRetries > 40) clearInterval(bootTimer);
  }, 150);

  window.proxsynthHitl = {
    refresh: poll,
    open: function () { open = true; poll(); render(); },
    close: function () { open = false; render(); },
    setHistory: function (flag) { historyMode = !!flag; if (historyMode) fetchRecent(); render(); },
  };
})();
