/* Proxsynth HITL Approval Gate UI — header trigger + top-right drawer with
   Pending/History tabs (History shows CONSUMED/EXPIRED/APPROVED/DENIED decisions).
   Includes live pending counter badges, first-class tool_install rendering and
   visibility-aware polling. */
(function () {
  if (window.proxsynthHitl) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.currentProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }
  function refreshIcons(root) { return window.proxsynthUi.refreshIcons(root); }
  function humanStatus(raw) { return window.proxsynthUi.humanStatus(raw); }
  function statusPill(raw) { return window.proxsynthUi.statusPill(raw); }

  var approvals = [];
  var recent = [];
  var open = false;
  var historyMode = false;
  var seen = {};
  var wrap = null;
  var pollTask = null;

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

  function ensureSidebarMount() {
    var aside = document.querySelector('aside[aria-label="Application Navigation Rail"]');
    if (!aside) return null;
    var mount = document.getElementById("hitlSidebarMount");
    if (!mount) {
      mount = el("div", { id: "hitlSidebarMount", style: { padding: "0 8px 6px", flexShrink: "0" } });
      aside.appendChild(mount);
    } else if (mount.parentNode !== aside) {
      aside.appendChild(mount);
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
          var label = String(a.action_type || "high-risk action");
          var targetLabel = String(a.target || "unknown");
          if (String(a.action_type || "").toLowerCase() === "tool_install") {
            var det = a.details || {};
            label = "custom package install";
            targetLabel = String(det.package_name || det.package || a.target || "unknown") + " (" + String(det.source || "apt") + ")";
          }
          toast("HITL Approval Required",
            label + " -> " + targetLabel + " (request " + String(a.request_id).slice(0, 8) + "). Open the approval drawer.",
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
    if (document.hidden) return;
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
      // Immediate local UI refresh before the authoritative poll resolves.
      approvals = approvals.filter(function (a) { return a.request_id !== requestId; });
      render();
      var verb = decision === "APPROVED" ? "approved" : "denied";
      toast("HITL " + decision, "Approval request " + String(requestId).slice(0, 8) + " " + verb + ".", "success");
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

  function parseExpiryMs(value) {
    if (!value) return null;
    var str = String(value).trim();
    if (!/[zZ]|[+-]\d\d:?\d\d$/.test(str)) str += "Z";
    var ms = Date.parse(str);
    return isNaN(ms) ? null : ms;
  }

  function ttlLabel(a) {
    var ms = parseExpiryMs(a && a.expires_at);
    if (ms === null) return "No expiry metadata";
    var diff = Math.floor((ms - Date.now()) / 1000);
    if (diff <= 0) return "Expired";
    var h = Math.floor(diff / 3600);
    var m = Math.floor((diff % 3600) / 60);
    var s = diff % 60;
    if (h > 0) return "Expires in " + h + "h " + m + "m";
    if (m > 0) return "Expires in " + m + "m " + s + "s";
    return "Expires in " + s + "s";
  }

  function infoRow(label, value, mono) {
    var row = el("div", { style: { display: "flex", gap: "8px", alignItems: "baseline", marginBottom: "3px" } });
    row.appendChild(el("span", { style: { minWidth: "86px", color: "var(--ds-ink-mute)", fontSize: "9px", textTransform: "uppercase", letterSpacing: "0.05em", fontWeight: "700" }, text: label }));
    row.appendChild(el("span", { style: { color: "var(--ds-ink)", fontSize: "11px", wordBreak: "break-word", fontFamily: mono === false ? "var(--ds-sans)" : "var(--ds-mono)" }, text: String(value === null || value === undefined || value === "" ? "-" : value) }));
    return row;
  }

  function renderToolInstallDetails(card, a, details) {
    var pkg = details.package_name || details.package || a.target || "-";
    var source = String(details.source || "apt").toLowerCase() === "pipx" ? "pipx" : String(details.source || "apt").toLowerCase();
    var container = details.container || "proxsynth-kali-worker";
    var reason = a.reason || details.reason || details.agent_reason || details.message || "No reason supplied by agent";
    var fp = String(a.action_fingerprint || "").slice(0, 12) || "-";

    var box = el("div", { style: { padding: "7px 8px", borderRadius: "7px", background: "var(--ds-sunken)", border: "1px solid var(--ds-line)", marginBottom: "6px" } });
    box.appendChild(infoRow("Package", pkg));
    var srcRow = el("div", { style: { display: "flex", gap: "8px", alignItems: "center", marginBottom: "3px" } });
    srcRow.appendChild(el("span", { style: { minWidth: "86px", color: "var(--ds-ink-mute)", fontSize: "9px", textTransform: "uppercase", letterSpacing: "0.05em", fontWeight: "700" }, text: "Source" }));
    srcRow.appendChild(el("span", { class: "ds-pill " + (source === "pipx" ? "ds-pill--verified" : "ds-pill--pending"), text: source }));
    srcRow.appendChild(el("span", { style: { color: "var(--ds-ink-dim)", fontSize: "10px" }, text: source === "pipx" ? "isolated pipx environment" : "apt package manager" }));
    box.appendChild(srcRow);
    box.appendChild(infoRow("Container", container));
    box.appendChild(infoRow("Reason", reason, false));
    card.appendChild(box);

    var guard = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "5px", alignItems: "center", marginBottom: "6px" } });
    guard.appendChild(el("span", {
      class: "ds-pill ds-pill--agent",
      text: "Single-Use • SHA-256 Fingerprint Bound",
      title: String(a.action_fingerprint || ""),
    }));
    guard.appendChild(el("span", {
      style: { fontFamily: "var(--ds-mono)", fontSize: "9px", padding: "2px 6px", borderRadius: "999px", border: "1px solid var(--ds-line)", background: "var(--ds-overlay)", color: "var(--ds-ink-dim)" },
      title: a.action_fingerprint || "",
      text: "fp: " + fp,
    }));
    guard.appendChild(el("span", {
      style: { fontFamily: "var(--ds-mono)", fontSize: "9px", padding: "2px 6px", borderRadius: "999px", border: "1px solid var(--ds-line)", background: "var(--ds-overlay)", color: "var(--ds-ink-dim)" },
      text: ttlLabel(a),
    }));
    card.appendChild(guard);
  }

  function renderDecisionCard(a, interactive) {
    var details = a.details || {};
    var isToolInstall = String(a.action_type || "").toLowerCase() === "tool_install";
    var card = el("div", { style: { padding: "9px", borderRadius: "8px", border: "1px solid var(--ds-line)", background: "var(--ds-void)", marginBottom: "8px" } });
    var top = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "5px", alignItems: "center", marginBottom: "5px" } });
    top.appendChild(el("span", { style: { padding: "1px 6px", borderRadius: "5px", background: "var(--ds-confirmed-wash)", color: interactive ? "var(--ds-confirmed)" : statusTone(a.status), fontWeight: "700", fontSize: "10px", border: "1px solid " + (interactive ? "var(--ds-confirmed)" : statusTone(a.status)) }, text: interactive ? (a.risk_level || "HIGH") : humanStatus(a.status) }));
    top.appendChild(el("span", { style: { fontWeight: "700" }, text: a.action_type || "action" }));
    top.appendChild(el("span", { style: { color: "var(--ds-ink-dim)" }, text: "project: " + (a.project || "default") }));
    if (interactive) {
      try { top.appendChild(statusPill("PENDING_HITL")); } catch (e) { }
    } else {
      try { top.appendChild(statusPill(a.status || "UNKNOWN")); } catch (e) { }
    }
    card.appendChild(top);

    if (isToolInstall) {
      renderToolInstallDetails(card, a, details);
    }

    card.appendChild(el("div", { style: { color: "var(--ds-ink)", wordBreak: "break-word", marginBottom: "3px" }, text: "Target: " + (a.target || "-") }));
    card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: "3px" }, text: statusSummary(a) }));
    if (a.campaign_id) card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: "3px" }, text: "campaign: " + a.campaign_id }));
    if (details && Object.keys(details).length) {
      card.appendChild(el("pre", { style: { margin: "0 0 6px", padding: "5px 6px", borderRadius: "5px", background: "var(--ds-sunken)", color: "var(--ds-ink-dim)", fontSize: "10px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "90px", overflow: "auto" }, text: JSON.stringify(details, null, 2) }));
    }
    card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: interactive ? "5px" : "0" }, text: "request_id: " + a.request_id + " | requested_by: " + (a.requested_by || "agent") + (a.decided_by ? " | decided_by: " + a.decided_by : "") }));
    if (a.reason && !isToolInstall) card.appendChild(el("div", { style: { color: "var(--ds-ink-dim)", fontSize: "10px", marginBottom: interactive ? "5px" : "0" }, text: "reason: " + a.reason }));
    if (interactive) {
      var reason = el("input", {
        id: "hitlReason_" + a.request_id, type: "text", placeholder: "Decision reason (optional)...",
        style: { width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "5px 7px", fontFamily: "var(--ds-mono)", fontSize: "10px", marginBottom: "6px" }
      });
      card.appendChild(reason);
      var row = el("div", { style: { display: "flex", gap: "6px" } });
      row.appendChild(el("button", { type: "button", class: "ds-btn ds-btn--primary", style: { fontSize: "10px", padding: "4px 9px" }, text: "Approve", onclick: function () { decide(a.request_id, "APPROVED"); } }));
      row.appendChild(el("button", { type: "button", class: "ds-btn ds-btn--danger", style: { fontSize: "10px", padding: "4px 9px" }, text: "Deny", onclick: function () { decide(a.request_id, "DENIED"); } }));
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

  function renderBadge(count) {
    return el("span", {
      id: "hitlPendingCount",
      class: "hitl-count-badge" + (count ? "" : " is-zero"),
      title: count + " pending approval(s)",
      text: String(count),
    });
  }

  function render() {
    var mount = ensureHeaderMount();
    var sidebarMount = ensureSidebarMount();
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
        "aria-label": "HITL Approval Queue, " + count + " pending",
        "aria-expanded": open ? "true" : "false",
        style: { display: "inline-flex", alignItems: "center", gap: "5px", padding: "5px 9px", fontSize: "11px", fontWeight: "700" },
        onclick: function () { open = !open; render(); if (open) poll(); },
      });
      btn.appendChild(document.createTextNode("HITL"));
      btn.appendChild(renderBadge(count));
      mount.appendChild(btn);
    }

    if (sidebarMount) {
      clear(sidebarMount);
      var sbtn = el("button", {
        id: "hitlSidebarBtn",
        type: "button",
        class: "hitl-sidebar-btn",
        title: "HITL Approval Queue (" + count + " pending)",
        "aria-label": "HITL Approval Queue, " + count + " pending",
        onclick: function () { open = true; render(); poll(); },
      });
      sbtn.appendChild(el("i", { "data-lucide": "shield-alert", style: { width: "13px", height: "13px", color: count ? "var(--ds-potential)" : "var(--ds-ink-mute)" } }));
      sbtn.appendChild(el("span", { style: { flex: "1", textAlign: "left" }, text: "Approvals" }));
      sbtn.appendChild(el("span", {
        id: "hitlSidebarPendingCount",
        class: "hitl-count-badge" + (count ? "" : " is-zero"),
        text: String(count),
      }));
      sidebarMount.appendChild(sbtn);
      refreshIcons(sidebarMount);
    }

    var wrapEl = ensureWrap();
    clear(wrapEl);
    if (!open) return;

    var drawer = el("div", {
      id: "hitlApprovalDrawer", role: "dialog", "aria-label": "HITL Approval Queue & History",
      style: {
        position: "fixed", top: "56px", right: "16px", zIndex: "10001",
        width: "min(460px, calc(100vw - 24px))", maxHeight: "calc(100vh - 72px)", overflowY: "auto",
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
    head.appendChild(el("button", { type: "button", class: "ds-btn", text: "\u2715", "aria-label": "Close HITL queue", style: { padding: "3px 7px" }, onclick: function () { open = false; render(); } }));
    drawer.appendChild(head);

    if (!historyMode) {
      if (!count) {
        if (window.proxsynthUi && window.proxsynthUi.emptyState) {
          drawer.appendChild(window.proxsynthUi.emptyState({
            icon: "shield-check",
            title: "No pending approvals",
            hint: "High-risk actions like OT writes, live AD ACL changes and custom tool installs pause here for explicit operator approval.",
            actions: [
              { label: "Connect AI", primary: true, onclick: function () { if (window.proxsynthConnectAi && window.proxsynthConnectAi.open) window.proxsynthConnectAi.open(); } },
              { label: "Refresh", onclick: poll },
            ],
          }));
        } else {
          drawer.appendChild(el("div", { style: { color: "var(--ds-ink-dim)", padding: "8px 0" }, text: "No pending high-risk actions. OT writes, live AD ACL changes and exploit/destructive CLI commands pause here for operator approval." }));
        }
      }
      visible.forEach(function (a) { drawer.appendChild(renderDecisionCard(a, true)); });
    } else {
      var history = recent.filter(function (a) { return proj === "ALL" || !a.project || a.project === proj; });
      if (!history.length) {
        if (window.proxsynthUi && window.proxsynthUi.emptyState) {
          drawer.appendChild(window.proxsynthUi.emptyState({
            icon: "history",
            title: "No approval history yet",
            hint: "Decisions on high-risk actions appear here with their fingerprint, decision reason and consumption timeline.",
            actions: [{ label: "View Pending", onclick: function () { historyMode = false; render(); } }],
          }));
        } else {
          drawer.appendChild(el("div", { style: { color: "var(--ds-ink-dim)", padding: "8px 0" }, text: "No approval decisions recorded yet." }));
        }
      }
      history.forEach(function (a) { drawer.appendChild(renderDecisionCard(a, false)); });
    }
    wrapEl.appendChild(drawer);
  }

  function init() {
    ensureWrap();
    ensureHeaderMount();
    ensureSidebarMount();
    render();
    poll();
    if (!pollTask) {
      if (window.proxsynthUi && window.proxsynthUi.startVisibleInterval) {
        pollTask = window.proxsynthUi.startVisibleInterval(poll, 5000);
      } else {
        pollTask = { stop: function () { }, refresh: poll };
        setInterval(poll, 5000);
      }
    }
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
  window.addEventListener("proxsynth-tab-changed", function () { if (open) poll(); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(init, 500); });
  // Header may be rendered slightly after DOMContentLoaded in slow loads.
  var bootRetries = 0;
  (function bootHeaderMount() {
    bootRetries += 1;
    if (ensureHeaderMount()) {
      render();
      if (bootRetries > 3) return;
    }
    if (bootRetries <= 40) setTimeout(bootHeaderMount, 150);
  })();

  window.proxsynthHitl = {
    refresh: poll,
    open: function () { open = true; poll(); render(); },
    close: function () { open = false; render(); },
    setHistory: function (flag) { historyMode = !!flag; if (historyMode) fetchRecent(); render(); },
    pendingCount: function () { return approvals.length; },
  };
})();
