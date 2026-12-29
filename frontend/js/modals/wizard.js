/* Proxsynth project setup in four steps: target, scope, sign-in, how to start.
   Strict / fail-closed scope is ON by default; writing to industrial devices is off. */
(function () {
  if (window.proxsynthWizard) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function getApp() { return window.proxsynthUi.getApp(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }
  function field(label, control, hint) { return window.proxsynthUi.field(label, control, hint); }

  function blank() {
    return {
      name: "", description: "", target: "", platform: "auto",
      strict_mode: true, allowed_hosts: "", allowed_cidrs: "", allowed_ports: "", blocked_patterns: "",
      ot_write_policy: "read_only", allowed_ot_endpoints: "", ot_register_ranges: "",
      raw_cookie: "", domain: "", bearer_token: "", login_url: "", login_payload: "", browser_login: false,
      execution_mode: "passive",
    };
  }
  var state = { open: false, step: 1, saving: false, error: "", caInfo: null, caError: "", data: blank() };
  var STEPS = ["Target", "Scope", "Sign-in", "Start"];
  var root = null;
  var opener = null;

  function control(node, key) {
    node.value = state.data[key] || "";
    node.addEventListener("input", function () { state.data[key] = node.value; });
    return node;
  }
  function input(key, placeholder, attrs) { return control(el("input", Object.assign({ class: "ds-input", type: "text", placeholder: placeholder || "", spellcheck: "false" }, attrs || {})), key); }
  function area(key, rows, placeholder) { return control(el("textarea", { class: "ds-textarea", rows: String(rows), placeholder: placeholder || "", spellcheck: "false" }), key); }
  function select(key, options, redraw) {
    var node = window.proxsynthUi.selectOf(options, state.data[key]);
    node.addEventListener("change", function () { state.data[key] = node.value; if (redraw) render(); });
    return node;
  }
  function pair(children) { return el("div", { class: "ds-form-pair" }, children); }
  function setting(attrs, title, note) {
    return el("label", { class: "ds-setting" }, [el("input", attrs), el("span", {}, [el("strong", { text: title }), el("small", { text: note })])]);
  }

  function parseTargetHost(raw) {
    var t = String(raw || "").trim();
    if (!t) return "";
    try { return (new URL(t.indexOf("://") === -1 ? "http://" + t : t).hostname || "").toLowerCase(); }
    catch (e) { return t.replace(/^https?:\/\//, "").split("/")[0].split(":")[0].toLowerCase(); }
  }
  function parseTargetPort(raw) {
    var t = String(raw || "").trim();
    if (!t) return null;
    try {
      var u = new URL(t.indexOf("://") === -1 ? "http://" + t : t);
      return u.port ? parseInt(u.port, 10) : (u.protocol === "https:" ? 443 : 80);
    } catch (e) { return null; }
  }
  function isIp(host) { return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.indexOf(":") !== -1; }
  function splitList(text) { return String(text || "").split(/[\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean); }

  // Text says what is wrong with the open step, or is empty.
  function nameProblem() {
    var name = String(state.data.name || "").trim().toLowerCase();
    if (!name) return "Enter a project name.";
    if (!/^[a-z0-9][a-z0-9._-]*$/.test(name)) return "The name can have lowercase letters, digits, dots, dashes and underscores.";
    var app = getApp();
    // The server returns the existing project for a known name, and its scope would be replaced.
    if (((app && app.projects) || []).some(function (p) { return String(p.name || p).toLowerCase() === name; })) return "The project " + name + " exists already. Choose another name.";
    state.data.name = name;
    return "";
  }
  function validateStep(step) {
    var d = state.data;
    if (step === 1) return nameProblem();
    if (step === 2) {
      if (d.strict_mode && !splitList(d.allowed_hosts).length && !parseTargetHost(d.target)) return "Enter at least one allowed host. Without it, nothing can be tested.";
      var port = splitList(d.allowed_ports).filter(function (p) { return !/^\d+$/.test(p) || +p < 1 || +p > 65535; })[0];
      if (port) return "“" + port + "” is not a port number.";
      if (d.ot_write_policy === "allowlist") {
        var ranges = window.proxsynthUi.textToRanges(d.ot_register_ranges);
        if (ranges.bad.length) return "“" + ranges.bad[0] + "” is not a register range such as 0-10.";
      }
    }
    if (step === 3) {
      if (d.login_payload.trim()) {
        try { JSON.parse(d.login_payload); } catch (e) { return "The sign-in data is not valid JSON: " + e.message; }
      }
      if ((d.browser_login || d.login_payload.trim()) && !d.login_url.trim()) return "Enter the sign-in address.";
      if ((d.raw_cookie.trim() || d.bearer_token.trim()) && !sessionHost()) return "Enter the host that the cookies or the token belong to.";
    }
    if (step === 4 && d.execution_mode === "autonomous" && !d.target.trim()) return "The agent needs a target. Go back to the first step and enter one.";
    return "";
  }
  function sessionHost() { return parseTargetHost(state.data.domain) || parseTargetHost(state.data.target) || parseTargetHost(splitList(state.data.allowed_hosts)[0]); }

  function go(step) {
    if (step > state.step) {
      var problem = validateStep(state.step);
      if (problem) return fail(problem);
    }
    state.error = "";
    state.step = step;
    render(true);
  }
  function fail(message) { state.error = message; render(); }

  function send(path, body, method) {
    return api(path, { method: method || "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(function (res) {
      if (res.ok) return res.json().catch(function () { return {}; });
      return res.json().catch(function () { return {}; }).then(function (err) {
        throw new Error(typeof err.detail === "string" ? err.detail : (err.error && err.error.message) || "the server answered " + res.status);
      });
    });
  }
  // Keep a failed optional step from hiding that the project itself exists.
  function optional(list, label, run) {
    return run().catch(function (e) { list.push(label + ": " + (e && e.message ? e.message : e)); });
  }
  function activate(name) {
    return send("/api/projects/active", { project: name, agent_id: "primary_agent" }).catch(function () { return null; }).then(function () {
      var app = getApp();
      if (!app) return null;
      return Promise.resolve(typeof app.fetchProjects === "function" ? app.fetchProjects() : null).then(function () {
        app.selectedProject = name;
        if (typeof app.onProjectChange === "function") app.onProjectChange();
        if (typeof app.fetchScopeConfig === "function") app.fetchScopeConfig();
      });
    });
  }

  function submit() {
    for (var step = 1; step <= 4; step += 1) {
      var problem = validateStep(step);
      if (problem) { state.step = step; return fail(problem); }
    }
    var d = state.data;
    var name = d.name;
    var strict = !!d.strict_mode;
    var host = parseTargetHost(d.target);
    var port = parseTargetPort(d.target);
    var hosts = splitList(d.allowed_hosts);
    if (host && hosts.indexOf(host) === -1) hosts.unshift(host);
    var cidrs = splitList(d.allowed_cidrs);
    if (strict && isIp(host) && host.indexOf(":") === -1 && cidrs.indexOf(host + "/32") === -1) cidrs.push(host + "/32");
    var ports = splitList(d.allowed_ports).map(Number);
    if (strict && port && ports.indexOf(port) === -1) ports.push(port);
    var path = "/api/projects/" + encodeURIComponent(name);
    var problems = [];
    var created = false;
    state.saving = true; state.error = "";
    render();

    send("/api/projects", { name: name, description: d.description || "", strict_mode: strict, lab_permissive: !strict }).then(function () {
      created = true;
      return send(path + "/scope", {
        scope_enabled: true, allowed_hosts: hosts, blocked_patterns: splitList(d.blocked_patterns),
        allow_internal_networks: !strict, verify_ssl: false, strict_mode: strict, lab_permissive: !strict,
      }, "PUT");
    }).then(function () {
      return send(path + "/engagement-scope", {
        strict_mode: strict, default_policy: strict ? "deny" : "allow",
        allowed_domains: hosts.filter(function (h) { return h !== "*" && !isIp(h); }), allowed_cidrs: cidrs, allowed_ports: ports,
        allowed_ot_endpoints: splitList(d.allowed_ot_endpoints), ot_write_policy: d.ot_write_policy || "read_only",
        ot_register_ranges: d.ot_write_policy === "allowlist" ? window.proxsynthUi.textToRanges(d.ot_register_ranges).ranges : [],
      }, "PUT");
    }).then(function () {
      if (d.raw_cookie.trim()) return optional(problems, "Cookies", function () {
        return send("/api/auth/cookies/import", { project: name, domain: sessionHost(), raw_cookie: d.raw_cookie.trim() })
          .then(function (r) { if (!r.cookie_count) throw new Error("none found in the text"); });
      });
    }).then(function () {
      // A secret project header reaches the proxy, the test tools and the agent, for this host only.
      if (d.bearer_token.trim()) return optional(problems, "Token", function () {
        return send(path + "/headers", { name: "Authorization", value: "Bearer " + d.bearer_token.trim().replace(/^bearer\s+/i, ""), host_patterns: [sessionHost()], is_secret: true, enabled: true });
      });
    }).then(function () {
      if (d.login_url.trim()) return optional(problems, "Sign-in", function () {
        return send("/api/auth/recipe", { project: name, login_url: d.login_url.trim(), method: "POST", payload: d.login_payload.trim() ? JSON.parse(d.login_payload) : {} });
      });
    }).then(function () {
      if (d.browser_login) return optional(problems, "Sign-in window", function () { return send("/api/auth/spawn", { project: name, login_url: d.login_url.trim() }); });
    }).then(function () {
      if (d.execution_mode === "autonomous") return optional(problems, "Agent", function () {
        return send("/api/engagements/start", { target: d.target.trim(), project: name, platform: d.platform || "auto", goal: "full_coverage", run_to_completion: false });
      });
    }).then(function () { return activate(name); }).then(function () {
      close(true);
      toast("Project " + name + " is ready", problems.length ? "Not saved: " + problems.join("; ") : hosts.length ? "Only the hosts in its scope can be reached." : "Every host can be reached. Use it only in a lab.", problems.length ? "warning" : "success");
    }).catch(function (e) {
      var why = e && e.message ? e.message : String(e);
      if (!created) { state.saving = false; return fail("The project was not created: " + why); }
      // Strict projects start closed, so a scope that was not saved allows nothing.
      return activate(name).then(function () {
        close(true);
        toast("Set the scope of " + name, "The project exists, but its scope was not saved: " + why, "error");
      });
    });
  }

  function quickBlankProject() {
    var problem = nameProblem();
    if (problem) return fail(problem);
    var name = state.data.name;
    state.saving = true; state.error = "";
    render();
    send("/api/projects", { name: name, description: state.data.description || "", strict_mode: true, lab_permissive: false })
      .then(function () { return activate(name); })
      .then(function () {
        close(true);
        toast("Project " + name + " created", "Nothing can be reached yet. Add hosts under Scope.", "success");
      }).catch(function (e) { state.saving = false; fail("The project was not created: " + (e && e.message ? e.message : e)); });
  }

  function loadCaInfo() {
    api("/api/ca/info").then(function (r) {
      if (!r.ok) throw new Error("the server answered " + r.status);
      return r.json();
    }).then(function (d) { state.caInfo = d; state.caError = ""; }).catch(function (e) { state.caError = e.message; })
      .then(function () { var box = document.getElementById("wizardCertificate"); if (box) fillCertificate(box); });
  }
  function fillCertificate(box) {
    clear(box);
    var keyed = function (u) { return window.proxsynthApi && window.proxsynthApi.appendKey ? window.proxsynthApi.appendKey(u) : u; };
    box.appendChild(el("p", {}, [el("strong", { text: "Trust the certificate" })]));
    box.appendChild(el("p", { class: "ds-text-dim", text: state.caError ? "The certificate could not be loaded: " + state.caError : "Install it in the browser or device you test with, so that its HTTPS traffic can be read." }));
    if (!state.caError) box.appendChild(el("div", { class: "ds-toolbar" }, [["PEM (.crt)", "pem"], ["DER (.cer)", "der"], ["Android (.0)", "android"]].map(function (f) {
      return el("a", { class: "ds-btn ds-btn--sm", href: keyed("/api/ca/export?format=" + f[1]), target: "_blank", rel: "noopener", text: f[0] });
    })));
    var sha = ((state.caInfo && state.caInfo.metadata) || {}).sha256;
    if (sha) box.appendChild(el("p", { class: "ds-text-dim ds-mono ds-cell-wrap", text: "SHA-256 " + sha }));
  }

  function stepBody() {
    var d = state.data;
    if (state.step === 1) return [
      field("Project name", input("name", "acme-shop", { autocomplete: "off" }), "Lowercase, without spaces."),
      field("Target (optional)", input("target", "https://shop.example.com"), "An address, host or IP. It becomes part of the scope."),
      field("Kind of target", select("platform", [["auto", "Find out automatically"], ["web", "Website or API"], ["network", "Network"], ["ad", "Active Directory"], ["mobile", "Mobile app"], ["firmware", "Firmware"], ["ot", "Industrial systems (OT)"]])),
      field("Description (optional)", area("description", 2)),
    ];
    if (state.step === 2) {
      var strict = el("input", { type: "checkbox", checked: !!d.strict_mode, onchange: function (ev) { d.strict_mode = ev.target.checked; render(); } });
      var ot = [
        field("Writing to devices", select("ot_write_policy", [["read_only", "Never, read only"], ["allowlist", "Only the devices listed below"]], true)),
        field("Devices", input("allowed_ot_endpoints", "10.20.4.7:502"), "host:port, separated by commas"),
      ];
      if (d.ot_write_policy === "allowlist") ot.push(field("Registers that may be written", input("ot_register_ranges", "0-10"), "Without a range every write is refused."));
      return [
        el("label", { class: "ds-setting" }, [strict, el("span", {}, [el("strong", { text: "Strict scope" }),
          el("small", { text: d.strict_mode ? "Recommended. Everything that is not listed here is stopped." : "Off: an empty list allows every host, internal networks included. Use this only in a lab." })])]),
        field("Allowed hosts", area("allowed_hosts", 2, parseTargetHost(d.target) || "shop.example.com"), parseTargetHost(d.target) ? parseTargetHost(d.target) + " is added for you. *.example.com covers every subdomain." : "One per line. *.example.com covers every subdomain."),
        pair([
          field("Allowed networks (optional)", area("allowed_cidrs", 2, "10.10.10.0/24")),
          field("Blocked addresses (optional)", area("blocked_patterns", 2, "/logout"), "Stopped even on an allowed host"),
        ]),
        field("Allowed ports (optional)", input("allowed_ports", "80, 443, 8443"), parseTargetPort(d.target) ? "Port " + parseTargetPort(d.target) + " of the target is added when strict scope is on." : "Empty allows every port."),
        el("details", { class: "ds-more", open: d.ot_write_policy === "allowlist" || d.allowed_ot_endpoints || d.platform === "ot" ? "" : null }, [el("summary", { text: "Industrial systems (OT)" }), pair(ot)]),
      ];
    }
    if (state.step === 3) return [
      el("p", { class: "ds-text-dim", text: "Optional. With a session, the agent can test what a signed-in user sees. You can add this later under Sessions." }),
      field("Cookies", area("raw_cookie", 3, "session=abc123; role=customer"), "A cookie string, a Cookie header, or a request copied as cURL."),
      pair([
        field("Token", input("bearer_token", "eyJhbGciOi…", { type: "password", autocomplete: "off" }), "Sent as Authorization: Bearer. Stored encrypted."),
        field("Host", input("domain", parseTargetHost(d.target) || "shop.example.com"), "Cookies and token are sent only here."),
      ]),
      el("details", { class: "ds-more", open: d.login_url || d.login_payload || d.browser_login ? "" : null }, [el("summary", { text: "Sign in again when the session expires" }), el("div", { class: "ds-fieldset" }, [
        field("Sign-in address", input("login_url", "https://shop.example.com/api/login")),
        field("Data to send (JSON)", area("login_payload", 3, '{"username": "tester", "password": "…"}')),
        setting({ type: "checkbox", checked: !!d.browser_login, onchange: function (ev) { d.browser_login = ev.target.checked; } }, "Open a browser window to sign in by hand", "Useful for two-factor sign-in. The cookies are saved when you are done."),
      ])]),
    ];
    var box = el("div", { id: "wizardCertificate", class: "ds-result" });
    fillCertificate(box);
    return [
      el("fieldset", { class: "ds-fieldset" }, [el("legend", { text: "Who starts" })].concat([
        ["passive", "You browse", "Proxsynth records the traffic and marks problems. Nothing runs by itself."],
        ["copilot", "You and the agent", "Connect your AI agent. It asks for approval before risky actions."],
        ["autonomous", "The agent starts now", "It maps and tests the target in the background. You can pause or stop it under Campaigns."],
      ].map(function (m) {
        return setting({ type: "radio", name: "execMode", checked: d.execution_mode === m[0], onchange: function () { d.execution_mode = m[0]; } }, m[1], m[2]);
      }))),
      box,
    ];
  }

  // `moved`: the step changed, so the focus goes to its first field.
  function render(moved) {
    if (!state.open) return;
    if (!root) {
      root = el("div", { id: "engagementWizardOverlay", class: "ds-modal", role: "dialog", "aria-modal": "true", "aria-label": "Set up a project" });
      root.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && !state.saving) { ev.stopPropagation(); close(); } });
      document.body.appendChild(root);
      moved = true;
    }
    clear(root);
    var last = state.step === 4;
    var form = el("form", { class: "ds-modal__card ds-wizard", novalidate: "" }, [
      el("h2", { class: "ds-modal__title", text: "Set up a project" }),
      el("ol", { class: "ds-steps" }, STEPS.map(function (label, i) {
        return el("li", { "aria-current": i + 1 === state.step ? "step" : null, "data-done": i + 1 < state.step ? "" : null, text: label });
      })),
      state.error ? el("p", { class: "ds-banner ds-banner--error", role: "alert", text: state.error }) : null,
    ].concat(stepBody(), [el("div", { class: "ds-modal__foot" }, [
      state.step === 1 ? el("button", { type: "button", class: "ds-btn ds-btn--quiet ds-foot-start", text: "Create without scope", title: "Creates an empty project. Nothing can be reached until you set its scope.", disabled: state.saving, onclick: quickBlankProject }) : null,
      el("button", { type: "button", class: "ds-btn", text: "Cancel", disabled: state.saving, onclick: function () { close(); } }),
      state.step > 1 ? el("button", { type: "button", class: "ds-btn", text: "Back", disabled: state.saving, onclick: function () { go(state.step - 1); } }) : null,
      el("button", { type: "submit", class: "ds-btn ds-btn--primary", text: state.saving ? "Creating" : last ? "Create project" : "Next", disabled: state.saving }),
    ])]));
    form.addEventListener("submit", function (ev) { ev.preventDefault(); if (last) submit(); else go(state.step + 1); });
    root.appendChild(form);
    if (moved) window.proxsynthUi.focusFirst(root);
  }

  function open() {
    opener = document.activeElement;
    state.open = true;
    state.step = 1;
    state.error = "";
    state.saving = false;
    render(true);
    loadCaInfo();
  }
  // `done`: the project exists. What was typed, passwords included, is forgotten.
  function close(done) {
    state.open = false;
    state.saving = false;
    if (done) state.data = blank();
    if (root && root.parentNode) root.parentNode.removeChild(root);
    root = null;
    try { if (opener && opener.isConnected) opener.focus(); } catch (e) { }
  }

  window.proxsynthWizard = { open: open, close: close, state: state };
  window.addEventListener("proxsynth-open-wizard", function () { open(); });
})();
