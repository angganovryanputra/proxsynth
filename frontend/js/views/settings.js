/* Proxsynth Settings view (P2.2/P2.3/P1.1): Root CA Wizard (PEM/DER/Android hash + Frida snippet),
   per-project mTLS client cert/key, and Project Bundle export/import. */
(function () {
  if (window.proxsynthSettings) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.concreteProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }
  function copyText(text) { return window.proxsynthUi.copyText(text); }
  var state = {
    caInfo: null, frida: null, mtls: null, busy: false, message: "", error: "",
    fridaHost: "127.0.0.1", fridaPort: "", fridaHostTouched: false,
  };

  function keyed(url) {
    if (window.proxsynthApi && window.proxsynthApi.appendKey) return window.proxsynthApi.appendKey(url);
    return url;
  }
  function inpStyle(extra) {
    return Object.assign({
      width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)",
      border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "7px 8px",
      fontFamily: "var(--ds-mono)", fontSize: "11px",
    }, extra || {});
  }
  function section(title, subtitle) {
    var s = el("section", { class: "ds-card", style: { padding: "12px", marginBottom: "12px" } });
    s.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700", marginBottom: "2px" }, text: title }));
    if (subtitle) s.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-mute)", marginBottom: "9px" }, text: subtitle }));
    return s;
  }

  function refresh() {
    var mount = document.getElementById("settingsMount");
    if (!mount) return;
    var proj = currentProject();
    state.message = ""; state.error = "";
    render();
    var a = getApp();
    var livePort = (a && a.proxyPort) ? String(a.proxyPort) : "8088";
    if (!state.fridaPort) state.fridaPort = livePort;
    if (!state.fridaHostTouched) state.fridaHost = "127.0.0.1";
    api("/api/ca/info").then(function (r) { return r.ok ? r.json() : null; }).then(function (d) { state.caInfo = d; render(); }).catch(function () { });
    fetchFridaSnippet();
    api("/api/projects/" + encodeURIComponent(proj) + "/mtls").then(function (r) { return r.ok ? r.json() : null; }).then(function (d) { state.mtls = d; render(); }).catch(function () { });
  }

  function fetchFridaSnippet() {
    var host = String(state.fridaHost || "127.0.0.1").trim() || "127.0.0.1";
    var port = String(state.fridaPort || "8088").trim() || "8088";
    return api("/api/ca/frida-snippet?host=" + encodeURIComponent(host) + "&port=" + encodeURIComponent(port))
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { state.frida = d; render(); })
      .catch(function () { });
  }

  function applyFridaTarget(host, port) {
    state.fridaHost = String(host || "").trim() || "127.0.0.1";
    state.fridaPort = String(port || state.fridaPort || "8088").trim() || "8088";
    state.fridaHostTouched = true;
    return fetchFridaSnippet();
  }

  function saveMtls(certEl, keyEl) {
    var proj = currentProject();
    var cert = certEl ? certEl.value.trim() : "";
    var key = keyEl ? keyEl.value.trim() : "";
    if (!cert || !key) { state.error = "Both client certificate PEM and private key PEM are required."; render(); return; }
    state.busy = true; render();
    api("/api/projects/" + encodeURIComponent(proj) + "/mtls", {
      method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_cert_pem: cert, client_key_pem: key }),
    }).then(function (r) { return r.json().then(function (d) { if (!r.ok) throw new Error(d.detail || ("HTTP " + r.status)); return d; }); })
      .then(function (d) {
        state.busy = false; state.message = "mTLS client certificate saved (encrypted at rest) for project " + proj + ".";
        state.mtls = { configured: !!d.configured, project: proj };
        toast("mTLS saved", state.message, "success");
        render();
      }).catch(function (e) { state.busy = false; state.error = "mTLS save failed: " + e.message; render(); });
  }

  function clearMtls() {
    var proj = currentProject();
    state.busy = true; render();
    api("/api/projects/" + encodeURIComponent(proj) + "/mtls", {
      method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_cert_pem: "", client_key_pem: "" }),
    }).then(function () { state.busy = false; state.mtls = { configured: false, project: proj }; state.message = "mTLS cleared."; render(); })
      .catch(function (e) { state.busy = false; state.error = e.message; render(); });
  }

  function bundleReadError(res) {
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

  function bundleImported(d) {
    state.busy = false;
    state.error = "";
    var extracted = d.extracted_evidence !== undefined ? d.extracted_evidence : (d.evidence_imported || 0);
    var msg = "Bundle imported into project '" + d.project + "': " + (d.findings_imported || 0) +
      " finding(s), " + (d.evidence_imported || 0) + " evidence record(s), " + extracted + " extracted evidence file(s).";
    if (d.hash_mismatch) msg += " Skipped " + d.hash_mismatch + " hash-mismatch entr" + (d.hash_mismatch === 1 ? "y" : "ies") + ".";
    if (d.rejected_entries) msg += " Rejected " + d.rejected_entries + " unsafe/unknown entr" + (d.rejected_entries === 1 ? "y" : "ies") + ".";
    state.message = msg;
    toast("Bundle imported", msg, "success");
    var a = getApp(); if (a && typeof a.fetchProjects === "function") a.fetchProjects();
    render();
  }

  function bundleImportFailed(e) {
    state.busy = false;
    state.error = "Import failed: " + (e && e.message ? e.message : String(e));
    render();
  }

  function importBundle(fileInput, overrideInput) {
    var file = fileInput && fileInput.files && fileInput.files[0];
    if (!file) { state.error = "Choose a bundle .json or .zip file first."; render(); return; }
    var override = overrideInput ? overrideInput.value.trim() : "";
    var fname = String(file.name || "").toLowerCase();
    state.busy = true; state.error = ""; state.message = "";
    render();
    if (fname.slice(-4) === ".zip") {
      // Secure zip import: multipart upload via FormData (do NOT force Content-Type).
      var fd = new FormData();
      fd.append("file", file, file.name || "bundle.zip");
      if (override) fd.append("project", override);
      api("/api/projects/bundle/import-zip", { method: "POST", body: fd })
        .then(function (r) {
          if (!r.ok) return bundleReadError(r).then(function (m) { throw new Error(m); });
          return r.json();
        })
        .then(bundleImported)
        .catch(bundleImportFailed);
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      var bundle;
      try { bundle = JSON.parse(String(reader.result || "")); } catch (e) { bundleImportFailed(new Error("Invalid JSON bundle: " + e.message)); return; }
      api("/api/projects/bundle/import", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ bundle: bundle, project: override || null }),
      }).then(function (r) {
        if (!r.ok) return bundleReadError(r).then(function (m) { throw new Error(m); });
        return r.json();
      }).then(bundleImported).catch(bundleImportFailed);
    };
    reader.onerror = function () { bundleImportFailed(new Error("Failed to read bundle file.")); };
    reader.readAsText(file);
  }

  function render() {
    var mount = document.getElementById("settingsMount");
    if (!mount) return;
    clear(mount);
    var proj = currentProject();
    var wrap = el("div", { style: { height: "100%", overflowY: "auto", padding: "12px", background: "var(--ds-void)", color: "var(--ds-ink)", fontFamily: "var(--ds-mono)", boxSizing: "border-box" } });
    if (window.proxsynthUi && window.proxsynthUi.isGlobalProject()) {
      var bannerHost = el("div");
      window.proxsynthUi.renderAllProjectBanner(bannerHost);
      wrap.appendChild(bannerHost);
    }
    wrap.appendChild(el("div", { style: { fontSize: "14px", fontWeight: "700", marginBottom: "4px" }, text: "Scope & Settings" }));
    wrap.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-dim)", marginBottom: "12px" }, text: "Active project: " + proj + " · Root CA wizard, per-project mTLS, project bundle export/import." }));
    if (state.error) wrap.appendChild(el("div", { style: { padding: "8px 10px", marginBottom: "10px", borderRadius: "8px", background: "var(--ds-confirmed-wash)", border: "1px solid var(--ds-confirmed)", color: "var(--ds-confirmed)", fontSize: "11px" }, text: state.error }));
    if (state.message) wrap.appendChild(el("div", { style: { padding: "8px 10px", marginBottom: "10px", borderRadius: "8px", background: "var(--ds-verified-wash)", border: "1px solid var(--ds-verified)", color: "var(--ds-verified)", fontSize: "11px" }, text: state.message }));

    // Root CA Wizard
    var ca = section("Root CA Wizard", "Install the Proxsynth Root CA on test devices so HTTPS interception is trusted.");
    if (state.caInfo && state.caInfo.metadata) {
      var meta = state.caInfo.metadata;
      ca.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-dim)", wordBreak: "break-word", marginBottom: "8px" }, text: "SHA-256: " + (meta.sha256_fingerprint || meta.fingerprint_sha256 || meta.fingerprint || "available") }));
    } else {
      ca.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-mute)", marginBottom: "8px" }, text: "Loading CA metadata…" }));
    }
    var dl = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", marginBottom: "10px" } });
    [["Download PEM (.crt)", "/api/ca/export?format=pem"], ["Download DER (.cer)", "/api/ca/export?format=der"], ["Android System CA (.0 hash)", "/api/ca/export?format=android"]].forEach(function (p) {
      dl.appendChild(el("a", { class: "ds-btn", href: keyed(p[1]), target: "_blank", rel: "noopener", style: { textDecoration: "none" }, text: p[0] }));
    });
    ca.appendChild(dl);
    ca.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-mute)", marginBottom: "6px" }, text: "Android system CA: push the downloaded <subject_hash_old>.0 file to /system/etc/security/cacerts/ (rooted device/emulator)." }));
    // Target proxy host/port selector for physical devices (LAN IP), Android AVD (10.0.2.2) or local desktop.
    var fridaCtrl = el("div", { class: "ds-toolbar", style: { display: "flex", flexWrap: "wrap", gap: "6px", alignItems: "center", marginBottom: "8px" } });
    fridaCtrl.appendChild(el("span", { style: { fontSize: "10px", fontWeight: "700", color: "var(--ds-signal)" }, text: "FRIDA TARGET PROXY" }));
    var hostInput = el("input", { id: "fridaHostInput", type: "text", class: "ds-input", placeholder: "LAN IP / host (e.g. 192.168.1.20)", value: state.fridaHost || "127.0.0.1", style: { width: "170px" } });
    hostInput.value = state.fridaHost || "127.0.0.1";
    var portInput = el("input", { id: "fridaPortInput", type: "text", class: "ds-input", placeholder: "port", value: state.fridaPort || "8088", style: { width: "72px" } });
    portInput.value = state.fridaPort || "8088";
    function commitFridaInputs() { applyFridaTarget(hostInput.value, portInput.value); }
    hostInput.addEventListener("change", commitFridaInputs);
    portInput.addEventListener("change", commitFridaInputs);
    hostInput.addEventListener("keydown", function (ev) { if (ev.key === "Enter") commitFridaInputs(); });
    portInput.addEventListener("keydown", function (ev) { if (ev.key === "Enter") commitFridaInputs(); });
    fridaCtrl.appendChild(hostInput);
    fridaCtrl.appendChild(el("span", { style: { color: "var(--ds-ink-mute)" }, text: ":" }));
    fridaCtrl.appendChild(portInput);
    [["127.0.0.1 Local", "127.0.0.1"], ["10.0.2.2 Android AVD", "10.0.2.2"], ["Custom LAN IP", ""]].forEach(function (preset) {
      fridaCtrl.appendChild(el("button", {
        type: "button", class: "ds-btn", style: { fontSize: "10px", padding: "3px 7px" }, text: preset[0],
        onclick: function () {
          if (preset[1]) {
            hostInput.value = preset[1];
            applyFridaTarget(preset[1], portInput.value);
          } else {
            hostInput.focus();
            hostInput.select();
          }
        },
      }));
    });
    fridaCtrl.appendChild(el("button", {
      type: "button", class: "ds-btn ds-btn--primary", style: { fontSize: "10px", padding: "3px 7px" }, text: "Apply",
      onclick: commitFridaInputs,
    }));
    ca.appendChild(fridaCtrl);
    ca.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-mute)", marginBottom: "6px" }, text: "Physical Android devices need the host LAN IP (and proxy bound to 0.0.0.0); Android Emulator uses 10.0.2.2. Frida SSL-pinning bypass snippet:" }));
    if (state.frida) {
      var fridaBox = el("pre", { class: "ds-codeview", style: { margin: "0 0 6px", padding: "8px", fontSize: "10px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "180px", overflow: "auto" }, text: String(state.frida.launch_snippet || "") + "\n--- frida script ---\n" + String(state.frida.frida_script || "") });
      ca.appendChild(fridaBox);
      ca.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "Copy Frida Launch + Script", onclick: function () { copyText(String(state.frida.launch_snippet || "") + "\n\n" + String(state.frida.frida_script || "")); } }));
    }
    wrap.appendChild(ca);

    // Per-project mTLS
    var mt = section("Per-Project mTLS Client Certificate", "Client cert/key are AES-encrypted at rest and never returned by the API. The forward proxy loads them into httpx/SSLContext for this project.");
    var configured = !!(state.mtls && state.mtls.configured);
    mt.appendChild(el("div", { style: { fontSize: "11px", marginBottom: "8px", color: configured ? "var(--ds-verified)" : "var(--ds-ink-dim)" }, text: "Project '" + proj + "': " + (configured ? "mTLS CONFIGURED" : "not configured") }));
    var certArea = el("textarea", { rows: "4", placeholder: "-----BEGIN CERTIFICATE----- (client certificate PEM)", style: inpStyle({ marginBottom: "6px", resize: "vertical" }) });
    var keyArea = el("textarea", { rows: "4", placeholder: "-----BEGIN PRIVATE KEY----- (client private key PEM)", style: inpStyle({ marginBottom: "6px", resize: "vertical" }) });
    certArea.value = ""; keyArea.value = "";
    mt.appendChild(certArea); mt.appendChild(keyArea);
    var mtRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap" } });
    mtRow.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: state.busy ? "Saving…" : "Save mTLS Cert & Key", disabled: state.busy, onclick: function () { saveMtls(certArea, keyArea); } }));
    mtRow.appendChild(el("button", { class: "ds-btn ds-btn--danger", text: "Clear mTLS", disabled: state.busy, onclick: clearMtls }));
    mt.appendChild(mtRow);
    wrap.appendChild(mt);

    // Project Bundle
    var bd = section("Project Bundle Export / Import", "Portable JSON bundle: project settings, EngagementScope, findings, evidence metadata/hashes and optional HTTP logs.");
    var expRow = el("div", { style: { display: "flex", gap: "6px", flexWrap: "wrap", marginBottom: "10px" } });
    expRow.appendChild(el("a", { class: "ds-btn", href: keyed("/api/projects/" + encodeURIComponent(proj) + "/bundle/export?include_http_logs=false"), target: "_blank", rel: "noopener", style: { textDecoration: "none" }, text: "Export Bundle (no logs)" }));
    expRow.appendChild(el("a", { class: "ds-btn", href: keyed("/api/projects/" + encodeURIComponent(proj) + "/bundle/export?include_http_logs=true"), target: "_blank", rel: "noopener", style: { textDecoration: "none" }, text: "Export Bundle (+ HTTP logs)" }));
    expRow.appendChild(el("a", { class: "ds-btn ds-btn--primary", href: keyed("/api/projects/" + encodeURIComponent(proj) + "/bundle/export?format=zip&include_http_logs=false"), target: "_blank", rel: "noopener", style: { textDecoration: "none" }, text: "Export Bundle (.zip + evidence)" }));
    bd.appendChild(expRow);
    var fileInput = el("input", { type: "file", accept: ".json,.zip,application/json,application/zip", style: inpStyle({ marginBottom: "6px" }) });
    var overrideInput = el("input", { type: "text", placeholder: "Import as project (optional override)", style: inpStyle({ marginBottom: "6px" }) });
    bd.appendChild(fileInput); bd.appendChild(overrideInput);
    bd.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: state.busy ? "Working…" : "Import Bundle", disabled: state.busy, onclick: function () { importBundle(fileInput, overrideInput); } }));
    wrap.appendChild(bd);

    mount.appendChild(wrap);
  }

  window.proxsynthSettings = { refresh: refresh, state: state, open: function () { var a = getApp(); if (a) a.currentAppTab = "settings"; refresh(); } };
  window.addEventListener("proxsynth-project-changed", function () { if (document.getElementById("settingsMount")) refresh(); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(function () { if (document.getElementById("settingsMount")) refresh(); }, 800); });
})();
