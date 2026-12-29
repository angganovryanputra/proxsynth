/* Settings: certificate for test devices, client certificate per project, project bundles. */
(function () {
  if (window.proxsynthSettings) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.concreteProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function copyText(text) { return window.proxsynthUi.copyText(text); }
  var state = { frida: null, fridaHost: "127.0.0.1", fridaPort: "" };

  function keyed(url) { return window.proxsynthApi && window.proxsynthApi.appendKey ? window.proxsynthApi.appendKey(url) : url; }

  /* The shell is built once per project. Answers from the server update only their own
     part, so text typed in another part stays. */
  var parts = {};
  function status(part, message, isError) {
    var node = parts[part];
    if (!node) return;
    node.textContent = message || "";
    node.className = "ds-block__note " + (isError ? "ds-text-confirmed" : "ds-text-verified");
    node.hidden = !message;
  }
  function busy(part, on) {
    var mount = document.getElementById("settingsMount");
    if (mount) mount.querySelectorAll('[data-part="' + part + '"] button').forEach(function (b) { b.disabled = on; });
  }
  function readJson(res) {
    return res.text().then(function (raw) {
      var d = {};
      try { d = JSON.parse(raw || "{}"); } catch (e) { d = { detail: String(raw).slice(0, 300) }; }
      if (res.ok) return d;
      var why = d.detail || d.error || d.message;
      if (why && typeof why === "object") why = why.message || JSON.stringify(why);
      throw new Error(why || "the server answered " + res.status);
    });
  }

  function refresh() {
    var mount = document.getElementById("settingsMount");
    if (!mount) return;
    var proj = currentProject();
    var a = getApp();
    if (!state.fridaPort) state.fridaPort = String((a && a.proxyPort) || "8088");
    build(mount, proj);
    api("/api/ca/info").then(readJson).then(function (d) {
      var meta = d.metadata || {};
      parts.fingerprint.textContent = "SHA-256 " + (meta.sha256 || "not available") + (meta.not_after ? ", valid until " + meta.not_after.slice(0, 10) : "");
    }).catch(function (e) { parts.fingerprint.textContent = "The certificate details did not load: " + e.message; });
    fetchFridaSnippet();
    api("/api/projects/" + encodeURIComponent(proj) + "/mtls").then(readJson)
      .then(function (d) { if (proj === currentProject()) showMtls(d.configured); })
      .catch(function (e) { status("mtlsStatus", "The client certificate status did not load: " + e.message, true); });
  }

  function fetchFridaSnippet() {
    var host = String(state.fridaHost || "").trim() || "127.0.0.1";
    var port = String(state.fridaPort || "").trim() || "8088";
    return api("/api/ca/frida-snippet?host=" + encodeURIComponent(host) + "&port=" + encodeURIComponent(port)).then(readJson)
      .then(function (d) { state.frida = d; parts.frida.textContent = fridaText(); })
      .catch(function (e) { state.frida = null; parts.frida.textContent = "The script did not load: " + e.message; });
  }
  function fridaText() {
    return state.frida ? String(state.frida.launch_snippet || "") + "\n\n" + String(state.frida.frida_script || "") : "";
  }

  function showMtls(configured) {
    parts.mtlsState.textContent = configured ? "A client certificate is in use." : "No client certificate is set.";
    parts.mtlsRemove.hidden = !configured;
  }
  function putMtls(proj, cert, key, done) {
    busy("mtls", true);
    return api("/api/projects/" + encodeURIComponent(proj) + "/mtls", {
      method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_cert_pem: cert, client_key_pem: key }),
    }).then(readJson).then(function () { showMtls(!!cert); status("mtlsStatus", done); return true; })
      .catch(function (e) { status("mtlsStatus", "The certificate was not changed: " + e.message, true); })
      .then(function (ok) { busy("mtls", false); return ok; });
  }
  function saveMtls(proj, certEl, keyEl) {
    var cert = certEl.value.trim(), key = keyEl.value.trim();
    if (!cert || !key) return status("mtlsStatus", "Paste both the certificate and its private key.", true);
    putMtls(proj, cert, key, "Saved. The proxy uses it for " + proj + ".").then(function (ok) { if (ok) { certEl.value = ""; keyEl.value = ""; } });
  }
  function clearMtls(proj) {
    window.proxsynthUi.confirmDialog({
      title: "Remove the client certificate?", message: "Requests of " + proj + " are sent without it. The private key cannot be read back from Proxsynth.",
      confirmText: "Remove", danger: true,
    }).then(function (ok) { if (ok) putMtls(proj, "", "", "The client certificate was removed."); });
  }

  function importBundle(file, override) {
    if (!file) return status("bundleStatus", "Choose a .json or .zip bundle first.", true);
    busy("bundle", true);
    status("bundleStatus", "");
    var sent;
    if (/\.zip$/i.test(file.name || "")) {
      var fd = new FormData();
      fd.append("file", file, file.name);
      if (override) fd.append("project", override);
      sent = api("/api/projects/bundle/import-zip", { method: "POST", body: fd });
    } else {
      sent = file.text().then(function (raw) {
        var bundle;
        try { bundle = JSON.parse(raw); } catch (e) { throw new Error("the file is not valid JSON (" + e.message + ")"); }
        return api("/api/projects/bundle/import", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ bundle: bundle, project: override || null }),
        });
      });
    }
    sent.then(readJson).then(function (d) {
      var files = d.extracted_evidence !== undefined ? d.extracted_evidence : (d.evidence_imported || 0);
      var msg = "Imported into " + d.project + ": " + (d.findings_imported || 0) + " findings, " + (d.evidence_imported || 0) + " evidence records, " + files + " evidence files.";
      if (d.hash_mismatch) msg += " " + d.hash_mismatch + " skipped because the hash did not match.";
      if (d.rejected_entries) msg += " " + d.rejected_entries + " rejected as unsafe or unknown.";
      status("bundleStatus", msg);
      var a = getApp(); if (a && typeof a.fetchProjects === "function") a.fetchProjects();
    }).catch(function (e) { status("bundleStatus", "The bundle was not imported: " + (e && e.message ? e.message : e), true); })
      .then(function () { busy("bundle", false); });
  }

  function block(part, title, note, body) {
    return el("section", { class: "ds-block", "data-part": part }, [
      el("h2", { class: "ds-block__title", text: title }),
      el("p", { class: "ds-block__note", text: note }),
      el("div", { class: "ds-block__body" }, body),
    ]);
  }
  function download(label, path) { return el("a", { class: "ds-btn", href: keyed(path), target: "_blank", rel: "noopener", text: label }); }
  function hold(name, node) { parts[name] = node; return node; }

  function build(mount, proj) {
    clear(mount);
    parts = {};
    var field = window.proxsynthUi.field;
    var blocks = el("div", { class: "ds-blocks" });
    window.proxsynthUi.renderAllProjectBanner(blocks);

    var host = el("input", { id: "fridaHostInput", type: "text", class: "ds-input ds-mono", value: state.fridaHost });
    var port = el("input", { id: "fridaPortInput", type: "text", inputmode: "numeric", class: "ds-input ds-mono", value: state.fridaPort });
    function apply() { state.fridaHost = host.value; state.fridaPort = port.value; fetchFridaSnippet(); }
    host.addEventListener("change", apply);
    port.addEventListener("change", apply);
    function preset(label, value) {
      return el("button", { type: "button", class: "ds-btn ds-btn--sm", text: label, onclick: function () { if (value) { host.value = value; apply(); } else { host.focus(); host.select(); } } });
    }
    blocks.appendChild(block("ca", "Certificate for test devices", "Install it on a device so Proxsynth can read that device's HTTPS traffic.", [
      el("div", { class: "ds-toolbar" }, [
        download("PEM (.crt)", "/api/ca/export?format=pem"), download("DER (.cer)", "/api/ca/export?format=der"), download("Android system (.0)", "/api/ca/export?format=android"),
      ]),
      hold("fingerprint", el("p", { class: "ds-mono ds-cell-wrap ds-text-dim", text: "Loading the certificate details…" })),
      el("p", { class: "ds-text-dim" }, ["For the Android system store, copy the .0 file to ", el("code", { class: "ds-mono ds-cell-wrap", text: "/system/etc/security/cacerts/" }), " on a rooted device or emulator."]),
      el("details", { class: "ds-more" }, [
        el("summary", { text: "Frida script for apps that pin certificates" }),
        el("div", { class: "ds-block__body", style: { padding: "8px 0 0" } }, [
          el("div", { class: "ds-form-pair" }, [field("Address of this computer", host), field("Proxy port", port)]),
          el("div", { class: "ds-toolbar" }, [preset("This computer", "127.0.0.1"), preset("Android emulator", "10.0.2.2"), preset("Custom LAN IP", "")]),
          el("p", { class: "ds-text-dim", text: "A physical phone needs the LAN address of this computer, and the proxy has to listen on 0.0.0.0." }),
          hold("frida", el("pre", { class: "ds-codeview", style: { maxHeight: "260px" }, text: "Loading the script…" })),
          el("div", { class: "ds-toolbar" }, [el("button", { type: "button", class: "ds-btn", text: "Copy script", onclick: function () { if (state.frida) copyText(fridaText()); } })]),
        ]),
      ]),
    ]));

    var cert = el("textarea", { class: "ds-textarea", rows: "4", spellcheck: "false", placeholder: "-----BEGIN CERTIFICATE-----" });
    var key = el("textarea", { class: "ds-textarea", rows: "4", spellcheck: "false", placeholder: "-----BEGIN PRIVATE KEY-----" });
    blocks.appendChild(block("mtls", "Client certificate (mTLS)", "For targets that ask the client for a certificate. It is stored encrypted for " + proj + " and is never shown again.", [
      hold("mtlsState", el("p", { text: "Checking…" })),
      field("Certificate (PEM)", cert), field("Private key (PEM)", key),
      el("div", { class: "ds-toolbar" }, [
        el("button", { type: "button", class: "ds-btn ds-btn--primary", text: "Save certificate", onclick: function () { saveMtls(proj, cert, key); } }),
        hold("mtlsRemove", el("button", { type: "button", class: "ds-btn ds-btn--danger", text: "Remove certificate", hidden: true, onclick: function () { clearMtls(proj); } })),
      ]),
      hold("mtlsStatus", el("p", { role: "status", hidden: true })),
    ]));

    var base = "/api/projects/" + encodeURIComponent(proj) + "/bundle/export?";
    var file = el("input", { type: "file", class: "ds-input", accept: ".json,.zip,application/json,application/zip" });
    var name = el("input", { type: "text", class: "ds-input" });
    blocks.appendChild(block("bundle", "Move a project", "A bundle holds the settings, scope, findings and evidence of a project, so you can open it in another Proxsynth.", [
      el("div", { class: "ds-toolbar" }, [
        download("Export with evidence (.zip)", base + "format=zip&include_http_logs=false"),
        download("Export (.json)", base + "include_http_logs=false"),
        download("Export with requests (.json)", base + "include_http_logs=true"),
      ]),
      el("div", { class: "ds-form-pair" }, [field("Bundle to import", file), field("Import as project", name, "Optional. Empty keeps the name in the bundle.")]),
      el("div", { class: "ds-toolbar" }, [el("button", { type: "button", class: "ds-btn", text: "Import bundle", onclick: function () { importBundle(file.files[0], name.value.trim()); } })]),
      hold("bundleStatus", el("p", { role: "status", hidden: true })),
    ]));
    mount.appendChild(el("div", { class: "ds-work" }, [blocks]));
  }

  window.proxsynthSettings = { refresh: refresh, state: state, open: function () { var a = getApp(); if (a) a.currentAppTab = "settings"; refresh(); } };
  window.addEventListener("proxsynth-project-changed", refresh);
  document.addEventListener("DOMContentLoaded", function () { setTimeout(refresh, 800); });
})();
