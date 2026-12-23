/* Proxsynth Unified Findings & Triage Hub — all domains (web + multi-domain evidence).
   Zero-build module. Safe DOM rendering only (textContent / createElement). */
(function () {
  if (window.proxsynthFindings) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.currentProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function badge(text, tone) { return window.proxsynthUi.badge(text, tone); }

  var state = {
    findings: [],
    selectedId: null,
    selected: {},
    filters: { severity: "ALL", status: "ALL", domain: "ALL", search: "" },
    loading: false,
    error: "",
    manualOpen: false,
    manualLogId: null,
    manualProject: "",
    manualPrefill: null,
    manualError: "",
    editing: null,
  };

  function ui() { return window.proxsynthUi || null; }
  function notifyError(title, message) {
    var u = ui();
    if (u && typeof u.toast === "function") u.toast(title, message, "error");
  }

  function readApiError(res) {
    return res.text().then(function (raw) {
      if (!raw) return "HTTP " + res.status;
      try {
        var j = JSON.parse(raw);
        var d = j.detail || j.error || j.message;
        if (d && typeof d === "object") d = d.message || JSON.stringify(d);
        return String(d || raw);
      } catch (e) {
        return String(raw).slice(0, 300);
      }
    });
  }







  function domainOf(f) {
    if (f.platform) return String(f.platform).toUpperCase();
    if (f.evidence_id && !f.log_id) return "DOMAIN";
    return "WEB";
  }

  function statusTone(s) {
    s = String(s || "").toUpperCase();
    if (s === "VERIFIED_BY_ORACLE" || s === "CONFIRMED") return "verified";
    if (s === "FALSE_POSITIVE") return "neutral";
    if (s === "MANUAL_OPERATOR") return "agent";
    return "medium";
  }

  function filtered() {
    var f = state.filters;
    var q = (f.search || "").trim().toLowerCase();
    return state.findings.filter(function (x) {
      if (f.severity !== "ALL" && String(x.severity || "").toUpperCase() !== f.severity) return false;
      if (f.status !== "ALL" && String(x.verification_status || "UNVERIFIED").toUpperCase() !== f.status) return false;
      if (f.domain !== "ALL" && domainOf(x) !== f.domain) return false;
      if (q) {
        var blob = [x.title, x.description, x.category, x.evidence, x.remediation, x.project, x.control_ref, x.mitre_attack_id].join(" ").toLowerCase();
        if (blob.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function refresh() {
    state.loading = true;
    state.error = "";
    render();
    var proj = currentProject();
    var url = "/api/findings?project=" + encodeURIComponent(proj);
    return api(url).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function (data) {
      state.findings = Array.isArray(data) ? data : (data.findings || []);
      state.loading = false;
      render();
      var app = getApp();
      if (app) { try { app.fetchStats(); } catch (e) { } }
    }).catch(function (err) {
      state.loading = false;
      state.error = "Failed to load findings: " + (err && err.message ? err.message : err);
      render();
    });
  }

  function selectedFinding() {
    for (var i = 0; i < state.findings.length; i++) {
      if (String(state.findings[i].id) === String(state.selectedId)) return state.findings[i];
    }
    return null;
  }

  function selectedIds() {
    return Object.keys(state.selected).filter(function (k) { return state.selected[k]; }).map(function (k) { return parseInt(k, 10); });
  }

  function patchFinding(id, body) {
    return api("/api/findings/" + id, {
      method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    }).then(function (res) {
      if (!res.ok) return res.text().then(function (t) { throw new Error(t || ("HTTP " + res.status)); });
      return res.json();
    }).then(function () { return refresh(); });
  }

  function deleteFinding(id) {
    var u = ui();
    var ask = (u && typeof u.confirmDialog === "function")
      ? u.confirmDialog({ title: "Delete finding #" + id + "?", message: "This permanently removes the finding. This cannot be undone.", confirmText: "Delete", danger: true })
      : Promise.resolve(false);
    ask.then(function (ok) {
      if (!ok) return;
      api("/api/findings/" + id, { method: "DELETE" }).then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        if (String(state.selectedId) === String(id)) state.selectedId = null;
        return refresh();
      }).catch(function (e) { notifyError("Delete failed", e.message); });
    });
  }

  function openLog(logId) {
    var app = getApp();
    if (!app || !logId) return;
    app.currentAppTab = "proxy";
    if (typeof app.openInspectorModal === "function") app.openInspectorModal(logId);
    else if (typeof app.selectLog === "function") app.selectLog(logId);
  }

  function exportBulk(format) {
    var proj = currentProject();
    if (format === "markdown" || format === "md") format = "markdown";
    var url = "/api/findings/export?project=" + encodeURIComponent(proj) + "&format=" + encodeURIComponent(format);
    if (window.proxsynthApi && window.proxsynthApi.appendKey) url = window.proxsynthApi.appendKey(url);
    window.open(url, "_blank");
  }

  function sanitizeExcerpt(text, maxLen) {
    return String(text === null || text === undefined ? "" : text)
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, " ")
      .trim()
      .slice(0, maxLen || 700);
  }

  function buildEvidenceExcerpt(ctx) {
    var lines = [];
    var target = ctx.url || ctx.path || "/";
    lines.push((String(ctx.method || "HTTP").toUpperCase()) + " " + target);
    if (ctx.status_code) lines.push("Status: " + ctx.status_code);
    if (ctx.request_body) lines.push("Request excerpt: " + sanitizeExcerpt(ctx.request_body, 400));
    if (ctx.response_body) lines.push("Response excerpt: " + sanitizeExcerpt(ctx.response_body, 500));
    if (ctx.evidence) lines.push(String(ctx.evidence).slice(0, 400));
    return lines.join("\n").slice(0, 1500);
  }

  function openManualModal(prefill) {
    var pf = prefill || {};
    var a = getApp();
    var active = a && a.selectedProject ? a.selectedProject : "ALL";
    var proj = "";
    if (pf.project && String(pf.project).toUpperCase() !== "ALL") proj = String(pf.project).toLowerCase();
    else if (active && String(active).toUpperCase() !== "ALL") proj = String(active).toLowerCase();
    state.manualPrefill = pf;
    state.manualProject = proj;
    state.manualLogId = pf.log_id ? Number(pf.log_id) : null;
    state.manualError = "";
    state.manualOpen = true;
    render();
  }

  function openManualWithContext(ctx) {
    ctx = ctx || {};
    var method = String(ctx.method || "GET").toUpperCase();
    var pathPart = ctx.path || "";
    if (!pathPart && ctx.url) {
      try {
        var u = new URL(ctx.url);
        pathPart = u.pathname + (u.search || "");
      } catch (e) { pathPart = String(ctx.url); }
    }
    if (!pathPart) pathPart = "/";
    var prefill = {
      project: (ctx.project && String(ctx.project).toUpperCase() !== "ALL") ? ctx.project : "",
      log_id: ctx.log_id || null,
      platform: ctx.platform || "WEB",
      severity: ctx.severity || "MEDIUM",
      category: ctx.category || "MANUAL",
      title: ctx.title || ("Manual Finding on " + method + " " + pathPart).slice(0, 200),
      description: ctx.description || ("Manually promoted from " + (ctx.source || "traffic") + (ctx.url ? " for " + ctx.url : "")),
      remediation: ctx.remediation || "",
      evidence_text: ctx.evidence || buildEvidenceExcerpt(ctx),
      control_ref: ctx.control_ref || "",
    };
    var a = getApp();
    if (a && a.currentAppTab !== "findings") {
      // Promote can be triggered from Proxy Inspector / Repeater; switch to Findings first
      // so the manual finding modal mounts inside #findingsHubMount.
      a.currentAppTab = "findings";
      setTimeout(function () { openManualModal(prefill); }, 110);
    } else {
      openManualModal(prefill);
    }
  }

  function renderDetail(container) {
    var f = selectedFinding();
    if (!f) {
      container.appendChild(el("div", { style: { padding: "24px", color: "var(--ds-ink-dim)", fontSize: "12px", fontFamily: "var(--ds-mono)" }, text: "Select a finding to inspect evidence, hash provenance and triage actions." }));
      return;
    }
    var head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "8px", marginBottom: "10px" } });
    var titleWrap = el("div", { style: { minWidth: "0" } });
    titleWrap.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700", color: "var(--ds-ink)" }, text: f.title || "Untitled finding" }));
    var tags = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "4px", marginTop: "6px" } });
    tags.appendChild(badge(f.severity || "INFO", String(f.severity || "info").toLowerCase()));
    tags.appendChild(badge(f.verification_status || "UNVERIFIED", statusTone(f.verification_status)));
    tags.appendChild(badge(domainOf(f), "agent"));
    if (f.category) tags.appendChild(badge(f.category, "neutral"));
    if (f.control_ref) tags.appendChild(badge("CTRL " + f.control_ref, "neutral"));
    if (f.mitre_attack_id) tags.appendChild(badge("MITRE " + f.mitre_attack_id, "potential"));
    if (f.iec62443_ref) tags.appendChild(badge("IEC " + f.iec62443_ref, "neutral"));
    titleWrap.appendChild(tags);
    head.appendChild(titleWrap);
    var closeBtn = el("button", { class: "ds-btn", onclick: function () { state.selectedId = null; render(); }, text: "Close" });
    head.appendChild(closeBtn);
    container.appendChild(head);

    // Provenance hash badge (log_id / evidence_id)
    var prov = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", marginBottom: "10px", fontSize: "10px", fontFamily: "var(--ds-mono)" } });
    if (f.log_id) {
      prov.appendChild(el("button", {
        class: "ds-btn", style: { fontSize: "10px", padding: "3px 7px" },
        title: "Jump to HTTP transaction #" + f.log_id, text: "log_id #" + f.log_id + " (hash-verified)",
        onclick: function () { openLog(f.log_id); },
      }));
    }
    if (f.evidence_id) {
      prov.appendChild(el("span", {
        style: { padding: "3px 7px", borderRadius: "5px", border: "1px solid var(--ds-line)", background: "var(--ds-overlay)", color: "var(--ds-ink-dim)" },
        text: "evidence_id " + String(f.evidence_id).slice(0, 24) + (String(f.evidence_id).length > 24 ? "…" : "") + " (SHA-256 verified)",
      }));
    }
    if (f.project) prov.appendChild(el("span", { style: { padding: "3px 7px", borderRadius: "5px", border: "1px solid var(--ds-line)", background: "var(--ds-overlay)", color: "var(--ds-ink-dim)" }, text: "project: " + f.project }));
    if (f.oracle_name && f.oracle_name !== "NONE") prov.appendChild(el("span", { style: { padding: "3px 7px", borderRadius: "5px", border: "1px solid var(--ds-line)", background: "var(--ds-overlay)", color: "var(--ds-verified)" }, text: "oracle: " + f.oracle_name }));
    container.appendChild(prov);

    // Evidence viewer
    if (f.evidence || f.description || f.screenshot_url) {
      container.appendChild(el("div", { style: { fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.08em", color: "var(--ds-ink-mute)", margin: "10px 0 4px" }, text: "Evidence" }));
      if (f.evidence) {
        container.appendChild(el("pre", { class: "ds-codeview", style: { whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "180px", overflow: "auto", margin: "0 0 8px", fontSize: "11px" }, text: String(f.evidence) }));
      }
      if (f.description) {
        container.appendChild(el("div", { style: { fontSize: "12px", color: "var(--ds-ink-dim)", whiteSpace: "pre-wrap", marginBottom: "8px" }, text: f.description }));
      }
      if (f.screenshot_url) {
        var imgUrl = f.screenshot_url;
        if (window.proxsynthApi && window.proxsynthApi.appendKey) imgUrl = window.proxsynthApi.appendKey(imgUrl);
        var preview = el("img", { src: imgUrl, alt: "DOM XSS proof screenshot", style: { maxWidth: "100%", borderRadius: "8px", border: "1px solid var(--ds-line)", marginBottom: "8px" } });
        container.appendChild(preview);
      }
    }

    // Editable description / remediation
    var descLabel = el("div", { style: { fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.08em", color: "var(--ds-ink-mute)", margin: "10px 0 4px" }, text: "Description" });
    var descArea = el("textarea", { rows: "3", style: { width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "7px", fontFamily: "var(--ds-mono)", fontSize: "11px", resize: "vertical" } });
    descArea.value = f.description || "";
    var remLabel = el("div", { style: { fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.08em", color: "var(--ds-ink-mute)", margin: "10px 0 4px" }, text: "Remediation" });
    var remArea = el("textarea", { rows: "3", style: { width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "7px", fontFamily: "var(--ds-mono)", fontSize: "11px", resize: "vertical" } });
    remArea.value = f.remediation || "";
    var saveBtn = el("button", {
      class: "ds-btn ds-btn--primary", style: { marginTop: "8px" }, text: "Save Description & Remediation",
      onclick: function () {
        patchFinding(f.id, { description: descArea.value, remediation: remArea.value }).then(function () {
          var app = getApp(); if (app && app.showToast) app.showToast({ title: "Finding saved", message: "Description & remediation updated.", type: "success" });
        }).catch(function (e) { notifyError("Save failed", e.message); });
      },
    });
    container.appendChild(descLabel); container.appendChild(descArea);
    container.appendChild(remLabel); container.appendChild(remArea);
    container.appendChild(saveBtn);

    // Triage actions
    var triage = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "12px", paddingTop: "10px", borderTop: "1px solid var(--ds-line)" } });
    triage.appendChild(el("button", {
      class: "ds-btn", text: "Mark Verified / Confirmed",
      onclick: function () { patchFinding(f.id, { verification_status: "CONFIRMED" }); },
    }));
    var reasonInput = el("input", { type: "text", placeholder: "False positive reason…", style: { flex: "1 1 140px", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "6px 8px", fontFamily: "var(--ds-mono)", fontSize: "11px" } });
    triage.appendChild(reasonInput);
    triage.appendChild(el("button", {
      class: "ds-btn", text: "Mark False Positive",
      onclick: function () {
        var reason = (reasonInput.value || "").trim();
        if (!reason) { notifyError("Reason required", "Enter a false-positive reason first."); return; }
        patchFinding(f.id, { verification_status: "FALSE_POSITIVE", reason: reason });
      },
    }));
    triage.appendChild(el("button", {
      class: "ds-btn ds-btn--danger", text: "Delete Finding",
      onclick: function () { deleteFinding(f.id); },
    }));
    container.appendChild(triage);

    if (f.remediation && false) { /* remediation already editable above */ }
  }

  function render() {
    var mount = document.getElementById("findingsHubMount");
    if (!mount) return;
    clear(mount);
    var wrap = el("div", { style: { display: "flex", flexDirection: "column", height: "100%", background: "var(--ds-void)", color: "var(--ds-ink)", fontFamily: "var(--ds-mono)" } });

    // Header bar
    var header = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center", padding: "10px 12px", borderBottom: "1px solid var(--ds-line)", background: "var(--ds-raised)" } });
    header.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700" }, text: "Findings & Triage Hub" }));
    header.appendChild(badge(String(state.findings.length) + " total", "agent"));

    var sevSel = el("select", { style: selStyle() });
    ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].forEach(function (v) { sevSel.appendChild(el("option", { value: v, text: v })); });
    sevSel.value = state.filters.severity;
    sevSel.addEventListener("change", function () { state.filters.severity = sevSel.value; render(); });
    header.appendChild(sevSel);

    var stSel = el("select", { style: selStyle() });
    ["ALL", "VERIFIED_BY_ORACLE", "CONFIRMED", "UNVERIFIED", "MANUAL_REVIEW_REQUIRED", "MANUAL_OPERATOR", "FALSE_POSITIVE"].forEach(function (v) { stSel.appendChild(el("option", { value: v, text: v })); });
    stSel.value = state.filters.status;
    stSel.addEventListener("change", function () { state.filters.status = stSel.value; render(); });
    header.appendChild(stSel);

    var domSel = el("select", { style: selStyle() });
    ["ALL", "WEB", "NETWORK", "AD", "MOBILE", "FIRMWARE", "OT"].forEach(function (v) { domSel.appendChild(el("option", { value: v, text: v })); });
    domSel.value = state.filters.domain;
    domSel.addEventListener("change", function () { state.filters.domain = domSel.value; render(); });
    header.appendChild(domSel);

    var search = el("input", { type: "search", placeholder: "Search title, evidence, CWE/MITRE…", style: Object.assign(selStyle(), { minWidth: "200px", flex: "1 1 200px" }) });
    search.value = state.filters.search;
    search.addEventListener("input", function () { state.filters.search = search.value; renderTable(); });
    header.appendChild(search);

    header.appendChild(el("button", { class: "ds-btn", text: "Refresh", onclick: refresh }));
    header.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "+ Manual Finding", onclick: function () { openManualModal(); } }));
    wrap.appendChild(header);

    // Bulk action bar
    var bulk = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", alignItems: "center", padding: "6px 12px", borderBottom: "1px solid var(--ds-line)", background: "var(--ds-raised)" } });
    var ids = selectedIds();
    bulk.appendChild(el("span", { style: { fontSize: "11px", color: "var(--ds-ink-dim)" }, text: ids.length + " selected" }));
    var bulkStatus = el("select", { style: selStyle() });
    ["CONFIRMED", "FALSE_POSITIVE", "UNVERIFIED", "MANUAL_REVIEW_REQUIRED"].forEach(function (v) { bulkStatus.appendChild(el("option", { value: v, text: "Set status: " + v })); });
    bulk.appendChild(bulkStatus);
    bulk.appendChild(el("button", {
      class: "ds-btn", text: "Apply to Selected", disabled: ids.length === 0,
      onclick: function () {
        var target = bulkStatus.value;
        Promise.all(ids.map(function (id) { return patchFinding(id, { verification_status: target }); }))
          .then(function () { var app = getApp(); if (app && app.showToast) app.showToast({ title: "Bulk triage", message: ids.length + " finding(s) updated to " + target, type: "success" }); })
          .catch(function (e) { notifyError("Bulk update failed", e.message); });
      },
    }));
    bulk.appendChild(el("span", { style: { flex: "1" } }));
    bulk.appendChild(el("span", { style: { fontSize: "11px", color: "var(--ds-ink-mute)" }, text: "Bulk export:" }));
    [["sarif", "SARIF"], ["markdown", "Markdown"], ["nuclei", "Nuclei YAML"]].forEach(function (pair) {
      bulk.appendChild(el("button", { class: "ds-btn", text: pair[1], onclick: function () { exportBulk(pair[0]); } }));
    });
    wrap.appendChild(bulk);

    if (state.error) {
      wrap.appendChild(el("div", { style: { padding: "8px 12px", color: "var(--ds-confirmed)", fontSize: "11px", background: "var(--ds-confirmed-wash)" }, text: state.error }));
    }

    // Body: table + detail drawer side by side
    var body = el("div", { style: { flex: "1", display: "flex", minHeight: "0", overflow: "hidden" } });
    var tableWrap = el("div", { id: "findingsTableWrap", style: { flex: "1", overflow: "auto", minWidth: "0" } });
    var detailWrap = el("aside", { style: { width: "min(440px, 44%)", borderLeft: "1px solid var(--ds-line)", background: "var(--ds-raised)", overflowY: "auto", padding: "12px", boxSizing: "border-box" } });
    body.appendChild(tableWrap);
    body.appendChild(detailWrap);
    wrap.appendChild(body);
    mount.appendChild(wrap);

    function renderTable() {
      clear(tableWrap);
      var list = filtered();
      if (state.loading && !state.findings.length) {
        tableWrap.appendChild(el("div", { style: { padding: "24px", color: "var(--ds-ink-dim)", fontSize: "12px" }, text: "Loading findings…" }));
        return;
      }
      if (!list.length) {
        var hasAny = state.findings && state.findings.length > 0;
        if (window.proxsynthUi && window.proxsynthUi.emptyState) {
          tableWrap.appendChild(window.proxsynthUi.emptyState({
            icon: "alert-triangle",
            title: hasAny ? "No findings match these filters" : "No findings captured yet",
            hint: "Findings reported by web proxy traffic, multi-domain oracles and manual operator reviews appear here with verifiable evidence.",
            actions: [
              { label: "Connect AI", primary: true, onclick: function () { if (window.proxsynthConnectAi && window.proxsynthConnectAi.open) window.proxsynthConnectAi.open(); } },
              { label: "+ Manual Finding", onclick: function () { openManualModal(); } },
              { label: "Clear Filters", onclick: function () { state.filters = { severity: "ALL", status: "ALL", domain: "ALL", search: "" }; refresh(); } },
            ],
          }));
        } else {
          tableWrap.appendChild(el("div", { style: { padding: "24px", color: "var(--ds-ink-dim)", fontSize: "12px" }, text: "No findings match the current filters. Findings reported by web proxy, multi-domain oracles and manual operator entries appear here." }));
        }
        return;
      }
      var table = el("table", { class: "ds-table" });
      var thead = el("thead");
      var htr = el("tr");
      var allChk = el("input", { type: "checkbox" });
      allChk.addEventListener("change", function () { list.forEach(function (f) { state.selected[f.id] = allChk.checked; }); render(); });
      htr.appendChild(el("th", {}, [allChk]));
      ["Severity", "Finding", "Domain", "Status", "Project", "Tags"].forEach(function (h) { htr.appendChild(el("th", { text: h })); });
      thead.appendChild(htr); table.appendChild(thead);
      var tbody = el("tbody");
      list.forEach(function (f) {
        var tr = el("tr", { "aria-selected": String(f.id) === String(state.selectedId) ? "true" : "false" });
        var chk = el("input", { type: "checkbox" });
        chk.checked = !!state.selected[f.id];
        chk.addEventListener("click", function (ev) { ev.stopPropagation(); });
        chk.addEventListener("change", function () { state.selected[f.id] = chk.checked; });
        tr.appendChild(el("td", {}, [chk]));
        tr.appendChild(el("td", {}, [badge(f.severity || "INFO", String(f.severity || "info").toLowerCase())]));
        var titleTd = el("td", {});
        titleTd.appendChild(el("div", { style: { color: "var(--ds-ink)", fontWeight: "600", whiteSpace: "normal" }, text: f.title || "Untitled" }));
        if (f.evidence) titleTd.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: "420px" }, text: String(f.evidence).slice(0, 140) }));
        tr.appendChild(titleTd);
        tr.appendChild(el("td", {}, [badge(domainOf(f), "neutral")]));
        tr.appendChild(el("td", {}, [badge(f.verification_status || "UNVERIFIED", statusTone(f.verification_status))]));
        tr.appendChild(el("td", { text: f.project || "default" }));
        var tagText = [f.control_ref, f.mitre_attack_id, f.iec62443_ref].filter(Boolean).join(" / ") || "—";
        tr.appendChild(el("td", { text: tagText }));
        tr.addEventListener("click", function () { state.selectedId = f.id; render(); });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
    }

    renderTable();
    renderDetail(detailWrap);

    // Manual finding modal
    if (state.manualOpen) {
      var pf = state.manualPrefill || {};
      var app0 = getApp();
      var projectsList = (app0 && Array.isArray(app0.projects) ? app0.projects.map(function (p) { return p && p.name ? String(p.name).toLowerCase() : ""; }) : [])
        .filter(function (n) { return n && n !== "all"; });
      if (!projectsList.length) projectsList = ["default"];
      if (state.manualProject && projectsList.indexOf(state.manualProject) === -1) projectsList.unshift(state.manualProject);
      if (pf.project && String(pf.project).toUpperCase() !== "ALL" && projectsList.indexOf(String(pf.project).toLowerCase()) === -1) projectsList.unshift(String(pf.project).toLowerCase());

      var overlay = el("div", { style: { position: "fixed", inset: "0", zIndex: "10030", background: "rgba(0,0,0,0.75)", display: "flex", alignItems: "center", justifyContent: "center", padding: "16px" } });
      var card = el("div", { class: "ds-card", style: { width: "min(540px, 96vw)", maxHeight: "90vh", overflowY: "auto", background: "var(--ds-raised)", border: "1px solid var(--ds-line-strong)", borderRadius: "12px", padding: "16px", color: "var(--ds-ink)" } });
      card.appendChild(el("h3", { style: { margin: "0 0 10px", fontSize: "14px" }, text: "Add Manual Finding (MANUAL_OPERATOR)" }));

      if (String(currentProject()).toUpperCase() === "ALL" || !state.manualProject) {
        card.appendChild(el("div", { class: "ds-banner ds-banner--warn", style: { marginBottom: "8px", padding: "6px 8px", borderRadius: "6px", fontSize: "11px" }, text: "Global scope (ALL PROJECTS) is active — choose the target project for this finding. Findings are never written to ALL." }));
      }
      if (state.manualLogId) {
        card.appendChild(el("div", { style: { marginBottom: "8px" }, text: "Linked HttpLog: #" + state.manualLogId }));
      }
      if (state.manualError) {
        card.appendChild(el("div", { class: "ds-banner ds-banner--error", style: { marginBottom: "8px", padding: "6px 8px", borderRadius: "6px", fontSize: "11px" }, text: state.manualError }));
      }

      function field(label, node) {
        card.appendChild(el("div", { style: { fontSize: "10px", textTransform: "uppercase", color: "var(--ds-ink-mute)", margin: "8px 0 3px" }, text: label }));
        card.appendChild(node);
        return node;
      }

      var inProject = field("Target Project (required)", el("select", { style: inputStyle() }));
      if (!state.manualProject) inProject.appendChild(el("option", { value: "", text: "Select project..." }));
      projectsList.forEach(function (name) { inProject.appendChild(el("option", { value: name, text: name })); });
      inProject.value = state.manualProject || "";
      inProject.addEventListener("change", function () { state.manualProject = inProject.value; });

      var inTitle = field("Title", el("input", { style: inputStyle() }));
      inTitle.value = pf.title || "";
      var inSev = field("Severity", el("select", { style: inputStyle() }));
      ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].forEach(function (s) { inSev.appendChild(el("option", { value: s, text: s })); });
      inSev.value = pf.severity || "MEDIUM";
      var inPlatform = field("Domain / Platform", el("select", { style: inputStyle() }));
      ["WEB", "NETWORK", "AD", "MOBILE", "FIRMWARE", "OT"].forEach(function (s) { inPlatform.appendChild(el("option", { value: s, text: s })); });
      inPlatform.value = pf.platform || "WEB";
      var inCategory = field("Category", el("input", { style: inputStyle() }));
      inCategory.value = pf.category || "MANUAL";
      var inDesc = field("Description", el("textarea", { rows: "3", style: inputStyle() }));
      inDesc.value = pf.description || "";
      var inRem = field("Remediation", el("textarea", { rows: "3", style: inputStyle() }));
      inRem.value = pf.remediation || "";
      var inEv = field("Evidence", el("textarea", { rows: "5", style: inputStyle() }));
      inEv.value = pf.evidence_text || pf.evidence || "";
      var inCtrl = field("Control Ref / MITRE ATLAS / CWE", el("input", { style: inputStyle() }));
      inCtrl.value = pf.control_ref || "";

      var row = el("div", { style: { display: "flex", justifyContent: "flex-end", gap: "8px", marginTop: "12px" } });
      row.appendChild(el("button", {
        class: "ds-btn", text: "Cancel", onclick: function () {
          state.manualOpen = false; state.manualPrefill = null; state.manualLogId = null; state.manualError = ""; render();
        },
      }));
      row.appendChild(el("button", {
        class: "ds-btn ds-btn--primary", text: "Create Finding",
        onclick: function () {
          var title = String(inTitle.value || "").trim();
          var project = String(state.manualProject || inProject.value || "").trim().toLowerCase();
          if (!title) { state.manualError = "Title is required."; render(); return; }
          if (!project || project === "all") { state.manualError = "Select a concrete target project (ALL is not a writable project)."; render(); return; }
          state.manualError = "";
          api("/api/findings/manual", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              project: project,
              log_id: state.manualLogId || null,
              title: title, severity: inSev.value, platform: inPlatform.value,
              category: String(inCategory.value || "").trim() || "MANUAL",
              description: inDesc.value, remediation: inRem.value, evidence_text: inEv.value,
              control_ref: inCtrl.value,
            }),
          }).then(function (res) {
            if (!res.ok) return readApiError(res).then(function (msg) { throw new Error(msg); });
            return res.json();
          }).then(function () {
            state.manualOpen = false; state.manualPrefill = null; state.manualLogId = null; state.manualError = "";
            if (window.proxsynthUi && window.proxsynthUi.toast) window.proxsynthUi.toast("Finding created", "Manual finding saved.", "success");
            return refresh();
          }).catch(function (e) { state.manualError = "Create failed: " + e.message; render(); });
        },
      }));
      card.appendChild(row);
      overlay.appendChild(card);
      overlay.addEventListener("click", function (ev) {
        if (ev.target === overlay) { state.manualOpen = false; state.manualPrefill = null; state.manualLogId = null; state.manualError = ""; render(); }
      });
      wrap.appendChild(overlay);
    }
  }

  function selStyle() {
    return {
      background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)",
      borderRadius: "6px", padding: "5px 7px", fontFamily: "var(--ds-mono)", fontSize: "11px",
    };
  }
  function inputStyle() {
    return {
      width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)",
      border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "7px",
      fontFamily: "var(--ds-mono)", fontSize: "11px",
    };
  }

  window.proxsynthFindings = { refresh: refresh, open: function () { var app = getApp(); if (app) app.currentAppTab = "findings"; refresh(); }, openManualModal: openManualModal, openManualWithContext: openManualWithContext, state: state };
  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "FINDING_CREATED" || msg.type === "FINDING_UPDATED" || msg.type === "FINDING_DELETED") {
      var mount = document.getElementById("findingsHubMount");
      if (mount && mount.offsetParent !== null) refresh();
    }
  });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(refresh, 600); });
})();
