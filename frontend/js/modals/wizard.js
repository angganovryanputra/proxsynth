/* Proxsynth 4-step New Engagement Wizard (replaces native prompt() onboarding).
   Steps: Target & Platform -> Scope & Guardrails -> Auth & Session -> Execution Mode.
   Strict / fail-closed scope is ON by default; OT write policy defaults to read_only. */
(function () {
  if (window.proxsynthWizard) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function currentProject() { return window.proxsynthUi.concreteProject(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }

  var state = {
    open: false,
    step: 1,
    saving: false,
    error: "",
    caInfo: null,
    caError: "",
    data: {
      name: "",
      description: "",
      target: "",
      platform: "auto",
      strict_mode: true,
      allowed_hosts: "",
      allowed_cidrs: "",
      allowed_ports: "",
      blocked_patterns: "",
      ot_write_policy: "read_only",
      allowed_ot_endpoints: "",
      ot_register_ranges: "",
      raw_cookie: "",
      domain: "",
      bearer_token: "",
      login_url: "",
      login_payload: "{\n  \"username\": \"admin\",\n  \"password\": \"\"\n}",
      browser_login: false,
      execution_mode: "passive",
    },
  };
  var root = null;

  function inp(style) {
    return Object.assign({
      width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)",
      border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "7px 8px",
      fontFamily: "var(--ds-mono)", fontSize: "11px",
    }, style || {});
  }
  function field(label, control, hint) {
    var wrap = el("div", { style: { marginBottom: "10px" } });
    wrap.appendChild(el("label", { style: { display: "block", fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.07em", color: "var(--ds-ink-mute)", marginBottom: "4px" }, text: label }));
    wrap.appendChild(control);
    if (hint) wrap.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-mute)", marginTop: "3px" }, text: hint }));
    return wrap;
  }
  function boundInput(key, placeholder, type) {
    var n = el("input", { type: type || "text", placeholder: placeholder || "", style: inp() });
    n.value = state.data[key] || "";
    n.addEventListener("input", function () { state.data[key] = n.value; });
    return n;
  }
  function boundArea(key, rows, placeholder) {
    var n = el("textarea", { rows: String(rows || 3), placeholder: placeholder || "", style: inp({ resize: "vertical" }) });
    n.value = state.data[key] || "";
    n.addEventListener("input", function () { state.data[key] = n.value; });
    return n;
  }

  function parseTargetHost(raw) {
    var t = String(raw || "").trim();
    if (!t) return "";
    try {
      if (t.indexOf("://") === -1) t = "http://" + t;
      var u = new URL(t);
      return (u.hostname || "").toLowerCase();
    } catch (e) {
      return t.replace(/^https?:\/\//, "").split("/")[0].split(":")[0].toLowerCase();
    }
  }
  function parseTargetPort(raw) {
    try {
      var t = String(raw || "").trim();
      if (t.indexOf("://") === -1) t = "http://" + t;
      var u = new URL(t);
      if (u.port) return parseInt(u.port, 10);
      return u.protocol === "https:" ? 443 : 80;
    } catch (e) { return null; }
  }
  function isIp(host) { return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.indexOf(":") !== -1; }
  function splitList(text) {
    return String(text || "").split(/[\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
  }

  function loadCaInfo() {
    api("/api/ca/info").then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    }).then(function (d) { state.caInfo = d; state.caError = ""; render(); })
      .catch(function (e) { state.caError = "CA status unavailable: " + e.message; render(); });
  }

  function open() {
    if (!state.data.name) {
      state.data.name = (currentProject() && currentProject() !== "default") ? currentProject() : "";
    }
    state.open = true;
    state.step = 1;
    state.error = "";
    state.saving = false;
    render();
    loadCaInfo();
  }
  function close() {
    state.open = false;
    if (root && root.parentNode) root.parentNode.removeChild(root);
    root = null;
  }

  function validateStep() {
    if (state.step === 1) {
      var name = String(state.data.name || "").trim().toLowerCase();
      if (!name) return "Project name is required.";
      if (!/^[a-z0-9][a-z0-9._-]*$/.test(name)) return "Project name may only contain lowercase letters, digits, dots, dashes and underscores.";
      state.data.name = name;
    }
    if (state.step === 2) {
      if (state.data.strict_mode && !splitList(state.data.allowed_hosts).length && !parseTargetHost(state.data.target)) {
        return "Strict mode is ON: provide an allowed host/target or turn strict mode off (lab permissive).";
      }
    }
    return "";
  }

  function next() {
    var err = validateStep();
    if (err) { state.error = err; render(); return; }
    state.error = "";
    state.step = Math.min(4, state.step + 1);
    render();
  }
  function back() {
    state.error = "";
    state.step = Math.max(1, state.step - 1);
    render();
  }

  function submit() {
    var err = validateStep();
    if (err) { state.error = err; render(); return; }
    state.saving = true; state.error = "";
    render();

    var d = state.data;
    var name = d.name.trim().toLowerCase();
    var host = parseTargetHost(d.target) || parseTargetHost(d.allowed_hosts);
    var port = parseTargetPort(d.target);
    var strict = !!d.strict_mode;
    var allowedHosts = splitList(d.allowed_hosts);
    if (!allowedHosts.length && host) allowedHosts = [host];
    var allowedDomains = allowedHosts.filter(function (h) { return h && h !== "*" && !isIp(h); });
    var allowedCidrs = splitList(d.allowed_cidrs);
    if (strict && isIp(host) && host.indexOf(":") === -1 && allowedCidrs.indexOf(host + "/32") === -1) allowedCidrs.push(host + "/32");
    var allowedPorts = splitList(d.allowed_ports).map(function (p) { return parseInt(p, 10); }).filter(function (p) { return !isNaN(p); });
    if (strict && port && allowedPorts.indexOf(port) === -1) allowedPorts.push(port);
    var blockedPatterns = splitList(d.blocked_patterns);

    var chain = api("/api/projects", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name, description: d.description || "", strict_mode: strict, lab_permissive: !strict }),
    }).then(function (res) {
      if (!res.ok) throw new Error("Project creation failed (HTTP " + res.status + ")");
      return res.json();
    }).then(function () {
      return api("/api/projects/" + encodeURIComponent(name) + "/scope", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scope_enabled: true, allowed_hosts: allowedHosts, blocked_patterns: blockedPatterns,
          allow_internal_networks: !strict, verify_ssl: false, strict_mode: strict, lab_permissive: !strict,
        }),
      });
    }).then(function () {
      return api("/api/projects/" + encodeURIComponent(name) + "/engagement-scope", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          strict_mode: strict, default_policy: strict ? "deny" : "allow",
          allowed_domains: allowedDomains, allowed_cidrs: allowedCidrs, allowed_ports: allowedPorts,
          allowed_ot_endpoints: splitList(d.allowed_ot_endpoints),
          ot_write_policy: d.ot_write_policy || "read_only",
          ot_register_ranges: d.ot_register_ranges ? [d.ot_register_ranges] : [],
        }),
      });
    });

    var warnings = [];
    if (d.raw_cookie && d.raw_cookie.trim()) {
      var dom = (d.domain || "").trim() || host || "target.local";
      chain = chain.then(function () {
        return api("/api/auth/cookies/import", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ project: name, domain: dom, raw_cookie: d.raw_cookie.trim() }),
        }).then(function (r) { if (!r.ok) warnings.push("Cookie import failed (HTTP " + r.status + ")"); return null; })
          .catch(function (e) { warnings.push("Cookie import failed: " + e.message); });
      });
    }
    if (d.login_url && d.login_url.trim()) {
      chain = chain.then(function () {
        var payload = {};
        try { payload = JSON.parse(d.login_payload || "{}"); } catch (e) { payload = {}; }
        return api("/api/auth/recipe", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ project: name, login_url: d.login_url.trim(), method: "POST", payload: payload }),
        }).then(function (r) { if (!r.ok) warnings.push("Login macro save failed (HTTP " + r.status + ")"); return null; })
          .catch(function (e) { warnings.push("Login macro save failed: " + e.message); });
      });
    }
    if (d.browser_login && d.login_url && d.login_url.trim()) {
      chain = chain.then(function () {
        return api("/api/auth/spawn", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ project: name, login_url: d.login_url.trim() }),
        }).then(function (r) { if (!r.ok) warnings.push("Browser login spawn failed (HTTP " + r.status + ")"); return null; })
          .catch(function (e) { warnings.push("Browser login spawn failed: " + e.message); });
      });
    }
    if (d.bearer_token && d.bearer_token.trim()) {
      try { sessionStorage.setItem("proxsynth_bearer_" + name, d.bearer_token.trim()); } catch (e) { }
    }
    if (d.execution_mode === "autonomous" && (d.target || "").trim()) {
      chain = chain.then(function () {
        return api("/api/engagements/start", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target: d.target.trim(), project: name, platform: d.platform || "auto", goal: "full_coverage", run_to_completion: false }),
        }).then(function (r) { if (!r.ok) warnings.push("Autonomous engagement start failed (HTTP " + r.status + ")"); return null; })
          .catch(function (e) { warnings.push("Engagement start failed: " + e.message); });
      });
    }

    chain.then(function () {
      return api("/api/projects/active", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ project: name, agent_id: "primary_agent" }),
      }).catch(function () { return null; });
    }).then(function () {
      state.saving = false;
      var app = getApp();
      if (app) {
        app.selectedProject = name;
        if (typeof app.fetchProjects === "function") app.fetchProjects();
        if (typeof app.onProjectChange === "function") app.onProjectChange();
        if (typeof app.fetchScopeConfig === "function") app.fetchScopeConfig();
      }
      close();
      toast("Engagement Created",
        warnings.length ? ("Project '" + name + "' ready with warnings: " + warnings.join("; ")) : ("Project '" + name + "' initialized with " + (strict ? "strict fail-closed scope" : "lab-permissive scope") + "."),
        warnings.length ? "warning" : "success");
    }).catch(function (e) {
      state.saving = false;
      state.error = "Failed to create engagement: " + (e && e.message ? e.message : e);
      render();
    });
  }

  function quickBlankProject() {
    var name = String(state.data.name || "").trim().toLowerCase();
    if (!name) { state.error = "Enter a project name above first (or use the full 4-step wizard)."; render(); return; }
    if (!/^[a-z0-9][a-z0-9._-]*$/.test(name)) { state.error = "Project name may only contain lowercase letters, digits, dots, dashes and underscores."; render(); return; }
    state.saving = true; state.error = "";
    render();
    api("/api/projects", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name, description: state.data.description || "", strict_mode: true, lab_permissive: false }),
    }).then(function (res) {
      if (!res.ok) return res.text().then(function (t) { throw new Error(t || ("HTTP " + res.status)); });
      return res.json();
    }).then(function () {
      return api("/api/projects/active", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ project: name, agent_id: "primary_agent" }),
      }).catch(function () { return null; });
    }).then(function () {
      state.saving = false;
      var app = getApp();
      if (app) {
        app.selectedProject = name;
        if (typeof app.fetchProjects === "function") app.fetchProjects();
        if (typeof app.onProjectChange === "function") app.onProjectChange();
        if (typeof app.fetchScopeConfig === "function") app.fetchScopeConfig();
      }
      close();
      toast("Blank Project Created", "Project '" + name + "' created with strict fail-closed scope (strict_mode=true).", "success");
    }).catch(function (e) {
      state.saving = false;
      state.error = "Quick blank project failed: " + (e && e.message ? e.message : e);
      render();
    });
  }

  function render() {
    if (!state.open) return;
    if (!root) {
      root = el("div", {
        id: "engagementWizardOverlay", role: "dialog", "aria-modal": "true", "aria-label": "New Engagement Wizard",
        style: {
          position: "fixed", inset: "0", zIndex: "10040", background: "rgba(2,6,15,0.82)",
          backdropFilter: "blur(4px)", display: "flex", alignItems: "center", justifyContent: "center", padding: "16px",
          fontFamily: "var(--ds-mono)",
        },
      });
      root.addEventListener("click", function (ev) { if (ev.target === root && !state.saving) close(); });
      document.body.appendChild(root);
    }
    clear(root);
    var d = state.data;
    var card = el("div", {
      style: {
        width: "min(620px, 96vw)", maxHeight: "92vh", overflowY: "auto", background: "var(--ds-raised)",
        color: "var(--ds-ink)", border: "1px solid var(--ds-line-strong)", borderRadius: "14px",
        padding: "18px", boxShadow: "var(--ds-shadow-pop)", fontSize: "12px",
      },
      onkeydown: function (ev) { if (ev.key === "Escape" && !state.saving) close(); },
    });
    // Header + step indicator
    var head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" } });
    head.appendChild(el("div", { style: { fontSize: "15px", fontWeight: "700" }, text: "New Engagement Wizard" }));
    head.appendChild(el("button", { class: "ds-btn", text: "✕", title: "Close (Esc)", onclick: close }));
    card.appendChild(head);

    var steps = ["1. Target & Platform", "2. Scope & Guardrails", "3. Auth & Session", "4. Execution Mode"];
    var stepBar = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px", marginBottom: "14px" } });
    steps.forEach(function (label, idx) {
      var n = idx + 1;
      var active = n === state.step;
      var done = n < state.step;
      stepBar.appendChild(el("span", {
        style: {
          padding: "4px 9px", borderRadius: "999px", fontSize: "10px", fontWeight: "700",
          border: "1px solid " + (active ? "var(--ds-signal)" : "var(--ds-line)"),
          background: active ? "var(--ds-signal-wash)" : (done ? "var(--ds-verified-wash)" : "var(--ds-void)"),
          color: active ? "var(--ds-signal)" : (done ? "var(--ds-verified)" : "var(--ds-ink-mute)"),
        },
        text: label,
      }));
    });
    card.appendChild(stepBar);

    if (state.error) {
      card.appendChild(el("div", { style: { padding: "8px 10px", marginBottom: "10px", borderRadius: "8px", background: "var(--ds-confirmed-wash)", border: "1px solid var(--ds-confirmed)", color: "var(--ds-confirmed)", fontSize: "11px" }, text: state.error }));
    }

    var body = el("div");
    if (state.step === 1) {
      body.appendChild(field("Project Name (lowercase slug)", boundInput("name", "acme-web-engagement"), "New project becomes the active workspace. Scope defaults to strict fail-closed."));
      body.appendChild(field("Description", boundArea("description", 2, "Optional engagement notes")));
      body.appendChild(field("Primary Target (URL or host)", boundInput("target", "https://target.example.com or 127.0.0.1:8996"), "Used for strict scope allowlist and optional autonomous engagement start."));
      var plat = el("select", { style: inp() });
      ["auto", "web", "network", "ad", "mobile", "firmware", "ot"].forEach(function (p) { plat.appendChild(el("option", { value: p, text: p })); });
      plat.value = d.platform || "auto";
      plat.addEventListener("change", function () { d.platform = plat.value; });
      body.appendChild(field("Platform", plat));
      // Escape hatch for operators who only need an empty project: still fail-closed strict.
      var quickRow = el("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", marginTop: "10px", paddingTop: "8px", borderTop: "1px solid var(--ds-line)" } });
      quickRow.appendChild(el("span", { style: { fontSize: "10px", color: "var(--ds-ink-mute)" }, text: "Only need an empty workspace? Strict fail-closed scope is still applied." }));
      quickRow.appendChild(el("button", {
        type: "button", class: "ds-btn", style: { fontSize: "10px", padding: "4px 8px" }, disabled: state.saving,
        text: state.saving ? "Working…" : "Quick Blank Project (strict)",
        title: "Create a bare project with fail-closed strict_mode=true and lab_permissive=false",
        onclick: quickBlankProject,
      }));
      body.appendChild(quickRow);
    } else if (state.step === 2) {
      var strictRow = el("div", { style: { padding: "10px", borderRadius: "8px", border: "1px solid var(--ds-line)", background: "var(--ds-void)", marginBottom: "10px" } });
      var strictChk = el("input", { type: "checkbox" });
      strictChk.checked = !!d.strict_mode;
      strictChk.addEventListener("change", function () { d.strict_mode = strictChk.checked; render(); });
      strictRow.appendChild(el("label", { style: { display: "flex", alignItems: "center", gap: "8px", fontWeight: "700", cursor: "pointer" } }, [strictChk, "Strict fail-closed mode (recommended)"]));
      strictRow.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-dim)", marginTop: "5px" }, text: d.strict_mode ? "Strict ON: non-loopback targets require explicit allowlists; empty allowlists deny all." : "Strict OFF: lab-permissive legacy behavior. Only use in isolated labs." }));
      body.appendChild(strictRow);
      body.appendChild(field("Allowed Hosts / Targets (comma or newline separated)", boundArea("allowed_hosts", 2, parseTargetHost(d.target) || "target.example.com"), "Defaults to the primary target host if left empty."));
      body.appendChild(field("Allowed CIDRs", boundArea("allowed_cidrs", 2, "10.10.10.0/24"), "IP targets are auto-added as /32 when strict mode is on."));
      body.appendChild(field("Allowed Ports", boundInput("allowed_ports", "80, 443, 8080")));
      body.appendChild(field("Blocked Patterns / Denied CIDRs", boundArea("blocked_patterns", 2, "/logout, /admin/delete")));
      body.appendChild(field("OT Write Policy", (function () {
        var sel = el("select", { style: inp() });
        [["read_only", "read_only (default, no live writes)"], ["allowlist", "allowlist (register ranges required)"]].forEach(function (o) { sel.appendChild(el("option", { value: o[0], text: o[1] })); });
        sel.value = d.ot_write_policy || "read_only";
        sel.addEventListener("change", function () { d.ot_write_policy = sel.value; });
        return sel;
      })()));
      body.appendChild(field("Allowed OT Endpoints (host:port)", boundInput("allowed_ot_endpoints", "10.10.20.5:502"), "Comma-separated. Required for OT access in strict mode."));
    } else if (state.step === 3) {
      body.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-dim)", marginBottom: "10px" }, text: "Optional. Configure authenticated sessions so proxy traffic, fuzzer and autonomous agents can inject credentials." }));
      body.appendChild(field("Cookies / cURL / Header Block", boundArea("raw_cookie", 4, "Copy from DevTools as cURL or paste 'Cookie: session=...'"), "Imported via /api/auth/cookies/import (ActiveSession)."));
      body.appendChild(field("Domain (optional)", boundInput("domain", parseTargetHost(d.target) || "target.example.com")));
      body.appendChild(field("Bearer Token (optional)", boundInput("bearer_token", "eyJhbGciOi..." ), "Stored locally for the session; never shown in logs."));
      body.appendChild(field("Login Macro URL (optional)", boundInput("login_url", "https://target.example.com/api/login")));
      body.appendChild(field("Login Macro Payload (JSON)", boundArea("login_payload", 4, "{\"username\":\"admin\",\"password\":\"\"}")));
      var brChk = el("input", { type: "checkbox" });
      brChk.checked = !!d.browser_login;
      brChk.addEventListener("change", function () { d.browser_login = brChk.checked; });
      body.appendChild(el("label", { style: { display: "flex", alignItems: "center", gap: "8px", marginBottom: "8px", cursor: "pointer" } }, [brChk, "Open headed browser login after creation (/api/auth/spawn)"]));
    } else if (state.step === 4) {
      var modes = [
        ["passive", "Passive Proxy", "Nothing runs automatically. Operator browses or drives tools; Proxsynth records traffic and findings."],
        ["copilot", "Human Co-Pilot", "Agent assists with audit/triage tools while operator confirms HITL approvals for risky actions."],
        ["autonomous", "Autonomous Engagement", "Starts /api/engagements/start (background multi-phase task graph) for the primary target. Pause/Cancel/Steer from the Live Agent Terminal Drawer (Alt+J)."],
      ];
      modes.forEach(function (m) {
        var r = el("input", { type: "radio", name: "execMode" });
        r.checked = d.execution_mode === m[0];
        r.addEventListener("change", function () { d.execution_mode = m[0]; render(); });
        var box = el("label", {
          style: {
            display: "block", padding: "9px 10px", marginBottom: "7px", borderRadius: "8px", cursor: "pointer",
            border: "1px solid " + (d.execution_mode === m[0] ? "var(--ds-signal)" : "var(--ds-line)"),
            background: d.execution_mode === m[0] ? "var(--ds-signal-wash)" : "var(--ds-void)",
          },
        });
        box.appendChild(el("div", { style: { display: "flex", alignItems: "center", gap: "8px", fontWeight: "700" } }, [r, m[1]]));
        box.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-dim)", marginTop: "4px", marginLeft: "22px" }, text: m[2] }));
        body.appendChild(box);
      });

      // Root CA quick-check
      var caBox = el("div", { style: { marginTop: "10px", padding: "10px", borderRadius: "8px", border: "1px solid var(--ds-line)", background: "var(--ds-void)" } });
      caBox.appendChild(el("div", { style: { fontWeight: "700", marginBottom: "4px" }, text: "Root CA Quick-Check" }));
      if (state.caError) {
        caBox.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-potential)" }, text: state.caError }));
      } else if (!state.caInfo) {
        caBox.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-dim)" }, text: "Checking Root CA…" }));
      } else {
        var meta = state.caInfo.metadata || {};
        caBox.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-dim)", marginBottom: "6px" }, text: "Fingerprint (SHA-256): " + (meta.sha256_fingerprint || meta.fingerprint_sha256 || meta.fingerprint || "available") }));
        var dl = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "6px" } });
        function keyed(u) { return window.proxsynthApi && window.proxsynthApi.appendKey ? window.proxsynthApi.appendKey(u) : u; }
        [["PEM (.crt)", "/api/ca/export?format=pem"], ["DER (.cer)", "/api/ca/export?format=der"], ["Android hash (.0)", "/api/ca/export?format=android"]].forEach(function (p) {
          dl.appendChild(el("a", { class: "ds-btn", href: keyed(p[1]), target: "_blank", rel: "noopener", style: { textDecoration: "none" }, text: p[0] }));
        });
        caBox.appendChild(dl);
      }
      body.appendChild(caBox);

      var summary = el("div", { style: { marginTop: "10px", fontSize: "11px", color: "var(--ds-ink-dim)", whiteSpace: "pre-wrap" }, text: "Project: " + (d.name || "(unnamed)") + "\nTarget: " + (d.target || "(none)") + "\nPlatform: " + d.platform + "\nStrict mode: " + (d.strict_mode ? "ON (fail-closed)" : "OFF (lab permissive)") + "\nOT write policy: " + d.ot_write_policy + "\nExecution mode: " + d.execution_mode });
      body.appendChild(summary);
    }
    card.appendChild(body);

    // Footer nav
    var footer = el("div", { style: { display: "flex", justifyContent: "space-between", gap: "8px", marginTop: "14px", paddingTop: "10px", borderTop: "1px solid var(--ds-line)" } });
    var left = el("button", { class: "ds-btn", text: state.step === 1 ? "Cancel" : "← Back", onclick: state.step === 1 ? close : back, disabled: state.saving });
    footer.appendChild(left);
    var right = el("div", { style: { display: "flex", gap: "8px" } });
    if (state.step < 4) {
      right.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "Next →", onclick: next }));
    } else {
      right.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: state.saving ? "Creating…" : "Create Engagement", onclick: submit, disabled: state.saving }));
    }
    footer.appendChild(right);
    card.appendChild(footer);

    root.appendChild(card);
    try { var first = card.querySelector("input,textarea,select"); if (first && state.step === 1) first.focus(); } catch (e) { }
  }

  window.proxsynthWizard = { open: open, close: close, state: state };
  window.addEventListener("proxsynth-open-wizard", function () { open(); });
})();
