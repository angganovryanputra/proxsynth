/* Proxsynth Unified Findings & Triage Hub — all domains (web + multi-domain evidence).
   Zero-build module. Safe DOM rendering only (textContent / createElement). */
(function () {
  if (window.proxsynthFindings) return;

  var state = {
    findings: [],
    selectedId: null,
    selected: {},
    filters: { severity: "ALL", status: "ALL", domain: "ALL", search: "" },
    loading: false,
    error: "",
    manualOpen: false,
    editing: null,
  };

  function api(path, opts) {
    if (window.proxsynthApi && window.proxsynthApi.apiFetch) return window.proxsynthApi.apiFetch(path, opts);
    return fetch(path, opts);
  }

  function getApp() {
    try {
      if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]"));
    } catch (e) { }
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
      else if (k === "checked" || k === "value" || k === "selected") node[k] = attrs[k];
      else if (attrs[k] !== null && attrs[k] !== undefined) node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      if (typeof c === "string" || typeof c === "number") node.appendChild(document.createTextNode(String(c)));
      else node.appendChild(c);
    });
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function badge(text, tone) {
    var colors = {
      critical: ["var(--ds-confirmed)", "var(--ds-confirmed-wash)"],
      high: ["var(--ds-confirmed)", "var(--ds-confirmed-wash)"],
      medium: ["var(--ds-potential)", "var(--ds-potential-wash)"],
      low: ["var(--ds-signal)", "var(--ds-signal-wash)"],
      info: ["var(--ds-ink-dim)", "var(--ds-overlay)"],
      verified: ["var(--ds-verified)", "var(--ds-verified-wash)"],
      danger: ["var(--ds-confirmed)", "var(--ds-confirmed-wash)"],
      neutral: ["var(--ds-ink-dim)", "var(--ds-overlay)"],
      agent: ["var(--ds-agent)", "var(--ds-agent-wash)"],
    };
    var c = colors[String(tone || text || "").toLowerCase()] || colors.neutral;
    return el("span", {
      style: {
        display: "inline-flex", alignItems: "center", padding: "2px 7px", borderRadius: "5px",
        fontSize: "10px", fontFamily: "var(--ds-mono)", fontWeight: "700", letterSpacing: "0.03em",
        color: c[0], background: c[1], border: "1px solid " + c[0], whiteSpace: "nowrap",
      },
      text: String(text || ""),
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
    if (!window.confirm("Delete finding #" + id + "? This cannot be undone.")) return;
    api("/api/findings/" + id, { method: "DELETE" }).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      if (String(state.selectedId) === String(id)) state.selectedId = null;
      return refresh();
    }).catch(function (e) { window.alert("Delete failed: " + e.message); });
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

  function openManualModal() {
    state.manualOpen = true;
    render();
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
        }).catch(function (e) { window.alert("Save failed: " + e.message); });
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
        if (!reason) { window.alert("Enter a false-positive reason first."); return; }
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
    header.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "+ Manual Finding", onclick: openManualModal }));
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
          .catch(function (e) { window.alert("Bulk update failed: " + e.message); });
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
        tableWrap.appendChild(el("div", { style: { padding: "24px", color: "var(--ds-ink-dim)", fontSize: "12px" }, text: "No findings match the current filters. Findings reported by web proxy, multi-domain oracles and manual operator entries appear here." }));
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
      var overlay = el("div", { style: { position: "fixed", inset: "0", zIndex: "10030", background: "rgba(0,0,0,0.75)", display: "flex", alignItems: "center", justifyContent: "center", padding: "16px" } });
      var card = el("div", { style: { width: "min(520px, 96vw)", maxHeight: "90vh", overflowY: "auto", background: "var(--ds-raised)", border: "1px solid var(--ds-line-strong)", borderRadius: "12px", padding: "16px", color: "var(--ds-ink)" } });
      card.appendChild(el("h3", { style: { margin: "0 0 10px", fontSize: "14px" }, text: "Add Manual Finding (MANUAL_OPERATOR)" }));
      function field(label, node) {
        card.appendChild(el("div", { style: { fontSize: "10px", textTransform: "uppercase", color: "var(--ds-ink-mute)", margin: "8px 0 3px" }, text: label }));
        card.appendChild(node);
        return node;
      }
      var inTitle = field("Title", el("input", { style: inputStyle() }));
      var inSev = field("Severity", el("select", { style: inputStyle() }));
      ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].forEach(function (s) { inSev.appendChild(el("option", { value: s, text: s })); });
      inSev.value = "MEDIUM";
      var inPlatform = field("Domain / Platform", el("select", { style: inputStyle() }));
      ["WEB", "NETWORK", "AD", "MOBILE", "FIRMWARE", "OT"].forEach(function (s) { inPlatform.appendChild(el("option", { value: s, text: s })); });
      var inCategory = field("Category", el("input", { style: inputStyle() }));
      inCategory.value = "MANUAL";
      var inDesc = field("Description", el("textarea", { rows: "3", style: inputStyle() }));
      var inRem = field("Remediation", el("textarea", { rows: "3", style: inputStyle() }));
      var inEv = field("Evidence", el("textarea", { rows: "3", style: inputStyle() }));
      var inCtrl = field("Control Ref / MITRE ATLAS / CWE", el("input", { style: inputStyle() }));
      var row = el("div", { style: { display: "flex", justifyContent: "flex-end", gap: "8px", marginTop: "12px" } });
      row.appendChild(el("button", { class: "ds-btn", text: "Cancel", onclick: function () { state.manualOpen = false; render(); } }));
      row.appendChild(el("button", {
        class: "ds-btn ds-btn--primary", text: "Create Finding",
        onclick: function () {
          if (!inTitle.value.trim()) { window.alert("Title is required."); return; }
          api("/api/findings/manual", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              project: currentProject() === "ALL" ? "default" : currentProject(),
              title: inTitle.value.trim(), severity: inSev.value, platform: inPlatform.value,
              category: inCategory.value.trim() || "MANUAL",
              description: inDesc.value, remediation: inRem.value, evidence_text: inEv.value,
              control_ref: inCtrl.value,
            }),
          }).then(function (res) {
            if (!res.ok) throw new Error("HTTP " + res.status);
            state.manualOpen = false;
            return refresh();
          }).catch(function (e) { window.alert("Create failed: " + e.message); });
        },
      }));
      card.appendChild(row);
      overlay.appendChild(card);
      overlay.addEventListener("click", function (ev) { if (ev.target === overlay) { state.manualOpen = false; render(); } });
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

  window.proxsynthFindings = { refresh: refresh, open: function () { var app = getApp(); if (app) app.currentAppTab = "findings"; refresh(); }, state: state };
  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "FINDING_CREATED" || msg.type === "FINDING_UPDATED" || msg.type === "FINDING_DELETED") {
      var mount = document.getElementById("findingsHubMount");
      if (mount && mount.offsetParent !== null) refresh();
    }
  });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(refresh, 600); });
})();
