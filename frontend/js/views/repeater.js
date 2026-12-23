/* Proxsynth Repeater view helper module (P3 modularization + Batch 2 upgrades).
   - Pure-JS line-level side-by-side diff renderer (safe DOM nodes only)
   - Promote response to Manual Finding context
   - Keyboard shortcut Ctrl+Enter to send active request */
(function () {
  if (window.proxsynthRepeater) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function getApp() { return window.proxsynthUi.getApp(); }

  function open() { var a = getApp(); if (a) a.currentAppTab = "repeater"; }
  function addTab(tab, name) {
    var a = getApp();
    if (!a || typeof a.addRepeaterTab !== "function") return;
    a.addRepeaterTab(tab || { method: "GET", url: "", headersRaw: "{}", body: "" }, name || "Repeater");
    a.currentAppTab = "repeater";
  }
  function sendActive() {
    var a = getApp();
    if (a && typeof a.sendRepeaterRequest === "function") return a.sendRepeaterRequest();
  }
  function pinBaseline() {
    var a = getApp();
    if (a && typeof a.setRepeaterBaseline === "function") return a.setRepeaterBaseline();
  }
  function promoteToFinding() {
    var a = getApp();
    var tab = a && a.activeRepeaterTab;
    var resp = tab && tab.response;
    if (!window.proxsynthFindings || typeof window.proxsynthFindings.openManualWithContext !== "function") return;
    var url = (tab && tab.url) || "";
    var path = "/";
    try { path = url ? new URL(url).pathname : "/"; } catch (e) { path = url || "/"; }
    var active = a && a.selectedProject ? a.selectedProject : "ALL";
    window.proxsynthFindings.openManualWithContext({
      log_id: resp ? (resp.log_id || resp.linked_log_id || null) : null,
      project: (active && String(active).toUpperCase() !== "ALL") ? active : "",
      method: (tab && tab.method) || "GET",
      path: path,
      url: url,
      status_code: resp ? resp.status_code : null,
      request_body: (tab && tab.body) || "",
      response_body: resp ? (resp.response_body || "") : "",
      source: "Repeater",
    });
  }

  /* LCS-based line-level diff -> [{type:'same'|'add'|'del', text, aIdx, bIdx}] */
  function lineDiff(aText, bText) {
    var a = String(aText === null || aText === undefined ? "" : aText).split(/\r?\n/);
    var b = String(bText === null || bText === undefined ? "" : bText).split(/\r?\n/);
    var MAX = 900;
    if (a.length > MAX || b.length > MAX) {
      // Fallback for very large responses: simple prefix/suffix trim + block replace.
      var ops = [];
      var n = Math.max(a.length, b.length);
      for (var i = 0; i < n; i++) {
        if (i < a.length && i < b.length && a[i] === b[i]) ops.push({ type: "same", text: a[i], aIdx: i, bIdx: i });
        else {
          if (i < a.length) ops.push({ type: "del", text: a[i], aIdx: i, bIdx: -1 });
          if (i < b.length) ops.push({ type: "add", text: b[i], aIdx: -1, bIdx: i });
        }
      }
      return ops;
    }
    var nA = a.length, nB = b.length;
    var dp = [];
    for (var r = 0; r <= nA; r++) { dp.push(new Uint32Array(nB + 1)); }
    for (var x = nA - 1; x >= 0; x--) {
      for (var y = nB - 1; y >= 0; y--) {
        dp[x][y] = a[x] === b[y] ? (dp[x + 1][y + 1] + 1) : Math.max(dp[x + 1][y], dp[x][y + 1]);
      }
    }
    var out = [];
    var i = 0, j = 0;
    while (i < nA && j < nB) {
      if (a[i] === b[j]) { out.push({ type: "same", text: a[i], aIdx: i, bIdx: j }); i++; j++; }
      else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push({ type: "del", text: a[i], aIdx: i, bIdx: -1 }); i++; }
      else { out.push({ type: "add", text: b[j], aIdx: -1, bIdx: j }); j++; }
    }
    while (i < nA) { out.push({ type: "del", text: a[i], aIdx: i, bIdx: -1 }); i++; }
    while (j < nB) { out.push({ type: "add", text: b[j], aIdx: -1, bIdx: j }); j++; }
    return out;
  }

  function renderSideBySide(mount, baseText, currentText) {
    while (mount.firstChild) mount.removeChild(mount.firstChild);
    if (!baseText && !currentText) {
      mount.appendChild(document.createTextNode("No response body to diff."));
      return;
    }
    var ops = lineDiff(baseText, currentText);
    var stats = { add: 0, del: 0, same: 0 };
    ops.forEach(function (op) { stats[op.type] = (stats[op.type] || 0) + 1; });
    var summary = document.createElement("div");
    summary.className = "ds-diff-summary";
    summary.appendChild(document.createTextNode("Baseline ⇄ Current · +" + stats.add + " added · -" + stats.del + " removed · " + stats.same + " unchanged"));
    mount.appendChild(summary);

    var header = document.createElement("div");
    header.className = "ds-diff-row ds-diff-header";
    var h1 = document.createElement("span");
    h1.className = "ds-diff-cell";
    h1.textContent = "BASELINE (pinned)";
    var h2 = document.createElement("span");
    h2.className = "ds-diff-cell";
    h2.textContent = "CURRENT RESPONSE";
    header.appendChild(h1);
    header.appendChild(h2);
    mount.appendChild(header);

    ops.forEach(function (op) {
      var row = document.createElement("div");
      row.className = "ds-diff-row";
      var left = document.createElement("span");
      var right = document.createElement("span");
      left.className = "ds-diff-cell";
      right.className = "ds-diff-cell";
      if (op.type === "same") {
        left.className += " ds-diff-same";
        right.className += " ds-diff-same";
        left.textContent = " " + op.text;
        right.textContent = " " + op.text;
      } else if (op.type === "del") {
        left.className += " ds-diff-del";
        right.className += " ds-diff-empty";
        left.textContent = "- " + op.text;
        right.textContent = "";
      } else if (op.type === "add") {
        left.className += " ds-diff-empty";
        right.className += " ds-diff-add";
        left.textContent = "";
        right.textContent = "+ " + op.text;
      }
      row.appendChild(left);
      row.appendChild(right);
      mount.appendChild(row);
    });
  }

  var lastDiffSig = "";
  function renderRepeaterDomDiff() {
    var mount = document.getElementById("repeaterDomDiffMount");
    if (!mount) return;
    var a = getApp();
    var tab = a && a.activeRepeaterTab;
    if (!a || !tab || a.currentAppTab !== "repeater") return;
    var baseline = tab.baselineResponse;
    var current = tab.response;
    if (!baseline || !current) {
      if (lastDiffSig !== "empty") {
        lastDiffSig = "empty";
        while (mount.firstChild) mount.removeChild(mount.firstChild);
        mount.appendChild(document.createTextNode("Pin a baseline response (Set Current as Baseline) to diff subsequent sends line-by-line."));
      }
      return;
    }
    var baseBody = baseline.response_body || "";
    var curBody = current.response_body || "";
    var sig = String(baseline.id || baseline.status_code || baseBody.length) + "|" + baseBody.length + "|" + String(current.id || current.status_code || curBody.length) + "|" + curBody.length + "|" + (baseBody.slice(0, 64)) + "|" + (curBody.slice(0, 64));
    if (sig === lastDiffSig) return;
    lastDiffSig = sig;
    renderSideBySide(mount, baseBody, curBody);
  }


  function showBolaDiff(candidate) {
    var mount = document.getElementById("bolaDomDiffMount");
    if (!mount || !candidate) return;
    while (mount.firstChild) mount.removeChild(mount.firstChild);
    var header = document.createElement("div");
    header.className = "ds-toolbar";
    header.style.padding = "8px 10px";
    header.style.borderBottom = "1px solid var(--ds-line)";
    var title = document.createElement("span");
    title.style.fontWeight = "700";
    title.style.color = "var(--ds-signal)";
    title.textContent = "BOLA Response Diff · " + (candidate.method || "GET") + " " + (candidate.path || candidate.url || "");
    header.appendChild(title);
    var closeBtn = document.createElement("button");
    closeBtn.className = "ds-btn";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", function () { while (mount.firstChild) mount.removeChild(mount.firstChild); });
    header.appendChild(closeBtn);
    mount.appendChild(header);
    var baseline = String(candidate.response_body || "");
    var current = "";
    var roleName = "";
    var access = candidate.access || {};
    Object.keys(access).forEach(function (r) {
      if (current) return;
      var a = access[r] || {};
      if (a.state === "VULNERABLE") { current = String(a.evidence || a.summary || ""); roleName = r; }
    });
    if (!current) {
      Object.keys(access).forEach(function (r) {
        if (current || r === "primary") return;
        var a = access[r] || {};
        if (a.evidence) { current = String(a.evidence); roleName = r; }
      });
    }
    var body = document.createElement("div");
    body.style.padding = "8px 10px";
    mount.appendChild(body);
    if (!baseline && !current) {
      body.appendChild(document.createTextNode("No primary response body or vulnerable role evidence available to diff for this candidate."));
      return;
    }
    var label = document.createElement("div");
    label.style.fontSize = "10px";
    label.style.color = "var(--ds-ink-dim)";
    label.style.marginBottom = "6px";
    label.textContent = "Baseline: primary response (" + baseline.length + " B) vs Current: " + (roleName ? "role '" + roleName + "' evidence" : "evidence") + " (" + current.length + " B)";
    var diffHost = document.createElement("div");
    diffHost.className = "ds-diff-host";
    body.appendChild(label);
    body.appendChild(diffHost);
    renderSideBySide(diffHost, baseline, current);
  }

  window.proxsynthRepeater = {
    open: open,
    addTab: addTab,
    sendActive: sendActive,
    pinBaseline: pinBaseline,
    promoteToFinding: promoteToFinding,
    lineDiff: lineDiff,
    renderSideBySide: renderSideBySide,
    renderDomDiff: renderRepeaterDomDiff,
    showBolaDiff: showBolaDiff,
  };

  window.addEventListener("keydown", function (e) {
    var a = getApp();
    if (!a || a.currentAppTab !== "repeater") return;
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      sendActive();
    }
  });
  var repeaterPoll = function () {
    if (document.hidden) return;
    var a = getApp();
    if (!a || a.currentAppTab !== "repeater") return;
    if (document.getElementById("repeaterDomDiffMount")) {
      try { renderRepeaterDomDiff(); } catch (e) { }
    }
  };
  if (window.proxsynthUi && window.proxsynthUi.startVisibleInterval) {
    window.proxsynthUi.startVisibleInterval(repeaterPoll, 900);
  } else {
    setInterval(repeaterPoll, 900);
  }
})();
