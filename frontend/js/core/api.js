/* Proxsynth core API helper — PROXSYNTH_API_KEY support for REST, WebSockets & downloads.
   Zero-build, no external dependencies. Key is kept in sessionStorage by default; an explicit
   "Remember on this device" toggle persists it in localStorage. */
(function () {
  if (window.proxsynthApi && window.proxsynthApi.__installed) return;
  var SESSION_KEY = "proxsynth_api_key";
  var PERSIST_FLAG = "proxsynth_api_key_persist";
  var nativeFetch = window.fetch ? window.fetch.bind(window) : null;

  function getKey() {
    try {
      var k = sessionStorage.getItem(SESSION_KEY);
      if (k) return k;
      if (localStorage.getItem(PERSIST_FLAG) === "1") return localStorage.getItem(SESSION_KEY) || "";
    } catch (e) { }
    return "";
  }

  function setKey(key, persist) {
    key = String(key || "").trim();
    try {
      if (key) sessionStorage.setItem(SESSION_KEY, key); else sessionStorage.removeItem(SESSION_KEY);
      if (persist) {
        localStorage.setItem(PERSIST_FLAG, "1");
        if (key) localStorage.setItem(SESSION_KEY, key); else localStorage.removeItem(SESSION_KEY);
      } else {
        localStorage.removeItem(PERSIST_FLAG);
        localStorage.removeItem(SESSION_KEY);
      }
    } catch (e) { }
    try {
      window.dispatchEvent(new CustomEvent("proxsynth-auth-changed", { detail: { hasKey: !!key } }));
    } catch (e) { }
  }

  function clearKey() {
    setKey("", false);
    var st = document.getElementById("apiKeyAuthStatus");
    if (st) st.textContent = "API key cleared. Requests will use unauthenticated local mode.";
  }

  function appendKey(url) {
    var k = getKey();
    if (!k) return url;
    var sep = url.indexOf("?") === -1 ? "?" : "&";
    return url + sep + "api_key=" + encodeURIComponent(k);
  }

  function wsUrl(path) {
    return appendKey(path);
  }

  function withAuthHeaders(init) {
    var out = init ? Object.assign({}, init) : {};
    var headers = new Headers(out.headers || {});
    var k = getKey();
    if (k && !headers.has("X-Proxsynth-Key")) headers.set("X-Proxsynth-Key", k);
    out.headers = headers;
    return out;
  }

  if (nativeFetch) {
    window.fetch = function (input, init) {
      var url = typeof input === "string" ? input : (input && input.url) || "";
      var isApi = url.indexOf("/api/") === 0 || url.indexOf(window.location.origin + "/api/") === 0 ||
        url.indexOf("/oast/") === -1 && url.indexOf("://") === -1 && url.indexOf("/") === 0 && url.indexOf("/static/") !== 0;
      if (!isApi) return nativeFetch(input, init);
      var nextInit = withAuthHeaders(init);
      var p = nativeFetch(input, nextInit);
      if (p && typeof p.then === "function") {
        return p.then(function (resp) {
          if (resp && resp.status === 401) openAuthModal("Authentication required: enter the PROXSYNTH_API_KEY configured on the server.");
          return resp;
        });
      }
      return p;
    };
  }

  function apiFetch(url, options) {
    return window.fetch(url, options);
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") node.textContent = attrs[k];
      else if (k === "style") Object.assign(node.style, attrs[k]);
      else if (k.indexOf("on") === 0) node.addEventListener(k.slice(2), attrs[k]);
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) {
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function ensureModal() {
    if (document.getElementById("apiKeyAuthModal")) return document.getElementById("apiKeyAuthModal");
    var modal = el("div", {
      id: "apiKeyAuthModal",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": "API Key Authentication",
      style: {
        display: "none", position: "fixed", inset: "0", zIndex: "10020",
        background: "rgba(2,6,23,0.78)", backdropFilter: "blur(4px)",
        alignItems: "center", justifyContent: "center", padding: "16px",
        fontFamily: "var(--ds-sans, ui-sans-serif, system-ui, sans-serif)",
      },
    });
    var card = el("div", {
      style: {
        width: "min(460px, 96vw)", background: "var(--ds-raised, #111827)",
        color: "var(--ds-ink, #e2e8f0)", border: "1px solid var(--ds-line-strong, #334155)",
        borderRadius: "14px", padding: "18px", boxShadow: "0 20px 50px rgba(0,0,0,0.45)",
      },
    });
    var title = el("h3", { style: { margin: "0 0 6px", fontSize: "16px", fontWeight: "700" } }, ["API Key Authentication"]);
    var desc = el("p", { style: { margin: "0 0 12px", fontSize: "12px", color: "var(--ds-ink-dim, #94a3b8)" } }, [
      "This Proxsynth server enforces PROXSYNTH_API_KEY. Enter the key to unlock REST, WebSocket and Multi-Domain Console calls."
    ]);
    var input = el("input", {
      id: "apiKeyAuthInput", type: "password", autocomplete: "off", placeholder: "X-Proxsynth-Key",
      style: {
        width: "100%", boxSizing: "border-box", background: "var(--ds-void, #0b0f17)",
        color: "var(--ds-ink, #e2e8f0)", border: "1px solid var(--ds-line-strong, #334155)",
        borderRadius: "8px", padding: "9px 10px", fontFamily: "var(--ds-mono, monospace)", fontSize: "12px",
      },
    });
    input.value = getKey();
    var persistWrap = el("label", { style: { display: "flex", alignItems: "center", gap: "8px", margin: "10px 0", fontSize: "12px", color: "var(--ds-ink-dim, #94a3b8)" } });
    var persist = el("input", { id: "apiKeyAuthPersist", type: "checkbox" });
    try { persist.checked = localStorage.getItem(PERSIST_FLAG) === "1"; } catch (e) { }
    persistWrap.appendChild(persist);
    persistWrap.appendChild(document.createTextNode("Remember key on this device (localStorage)"));
    var status = el("div", { id: "apiKeyAuthStatus", style: { fontSize: "11px", minHeight: "18px", marginBottom: "10px", color: "var(--ds-ink-dim, #94a3b8)" } });
    var row = el("div", { style: { display: "flex", gap: "8px", justifyContent: "flex-end", flexWrap: "wrap" } });
    var btnStyle = {
      padding: "7px 12px", borderRadius: "8px", fontSize: "12px", cursor: "pointer",
      border: "1px solid var(--ds-line-strong, #334155)", background: "var(--ds-void, #0b0f17)",
      color: "var(--ds-ink, #e2e8f0)",
    };
    function testKey() {
      var candidate = String(input.value || "").trim();
      status.textContent = "Testing key against /api/projects ...";
      nativeFetch("/api/projects", { headers: { "X-Proxsynth-Key": candidate } }).then(function (r) {
        if (r.ok) {
          status.style.color = "var(--ds-verified, #34d399)";
          status.textContent = "Key valid (HTTP " + r.status + ").";
          setKey(candidate, persist.checked);
        } else {
          status.style.color = "var(--ds-confirmed, #fb7185)";
          status.textContent = "Key rejected (HTTP " + r.status + ").";
        }
      }).catch(function (e) {
        status.style.color = "var(--ds-confirmed, #fb7185)";
        status.textContent = "Connection error: " + (e && e.message ? e.message : e);
      });
    }
    function saveAndClose() {
      // setKey() dispatches "proxsynth-auth-changed"; the Alpine dashboard listens to
      // that event and reconnects both REST and WebSocket on the live instance.
      setKey(String(input.value || "").trim(), persist.checked);
      status.textContent = "Key stored. Reconnecting REST/WebSocket...";
      closeAuthModal();
    }
    var testBtn = el("button", { type: "button", style: btnStyle, onclick: testKey }, ["Test Key"]);
    var clearBtn = el("button", { type: "button", style: btnStyle, onclick: function () { input.value = ""; clearKey(); } }, ["Clear"]);
    var saveBtn = el("button", { type: "button", style: Object.assign({}, btnStyle, { background: "var(--ds-signal, #22d3ee)", color: "#020617", fontWeight: "700", borderColor: "transparent" }), onclick: saveAndClose }, ["Save & Connect"]);
    row.appendChild(clearBtn); row.appendChild(testBtn); row.appendChild(saveBtn);
    card.appendChild(title); card.appendChild(desc); card.appendChild(input); card.appendChild(persistWrap); card.appendChild(status); card.appendChild(row);
    modal.appendChild(card);
    modal.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") closeAuthModal();
      if (ev.key === "Enter" && ev.target === input) saveAndClose();
    });
    document.body.appendChild(modal);
    return modal;
  }

  function openAuthModal(message) {
    if (!document.body) return;
    var m = ensureModal();
    m.style.display = "flex";
    var st = document.getElementById("apiKeyAuthStatus");
    if (st) st.textContent = message || (getKey() ? "Update or clear the API key." : "Enter the server API key.");
    var input = document.getElementById("apiKeyAuthInput");
    if (input) { input.value = getKey(); try { input.focus(); } catch (e) { } }
    document.dispatchEvent(new CustomEvent("proxsynth-auth-modal-open"));
  }

  function closeAuthModal() {
    var m = document.getElementById("apiKeyAuthModal");
    if (m) m.style.display = "none";
  }

  function requestAuthModal(message) { openAuthModal(message); }

  // Global lock / key controls injected into the top bar when it exists.
  function mountHeaderControls() {
    var header = document.querySelector("header");
    if (!header || document.getElementById("apiKeyHeaderBtn")) return;
    // The dashboard header already renders API Key / Lock controls in markup; avoid duplicate pairs.
    if (header.querySelector('[onclick*="proxsynthApi"]')) return;
    var wrap = el("div", { id: "apiKeyHeaderBtn", style: { display: "inline-flex", gap: "4px" } });
    var keyBtn = el("button", {
      type: "button", title: "Configure PROXSYNTH_API_KEY", style: {
        padding: "6px 8px", borderRadius: "6px", border: "1px solid var(--ds-line-strong, #334155)",
        background: "var(--ds-void, #0b0f17)", color: "var(--ds-ink-dim, #94a3b8)", fontSize: "11px", cursor: "pointer",
      }, onclick: function () { openAuthModal(); },
    }, ["API Key"]);
    var lockBtn = el("button", {
      type: "button", title: "Lock / Clear stored API key", style: {
        padding: "6px 8px", borderRadius: "6px", border: "1px solid var(--ds-line-strong, #334155)",
        background: "var(--ds-void, #0b0f17)", color: "var(--ds-ink-dim, #94a3b8)", fontSize: "11px", cursor: "pointer",
      }, onclick: function () { clearKey(); },
    }, ["Lock"]);
    wrap.appendChild(keyBtn); wrap.appendChild(lockBtn);
    var right = header.lastElementChild || header;
    right.insertBefore(wrap, right.firstChild);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mountHeaderControls);
  else mountHeaderControls();

  window.proxsynthApi = {
    __installed: true,
    getKey: getKey, setKey: setKey, clearKey: clearKey,
    appendKey: appendKey, wsUrl: wsUrl, apiFetch: apiFetch,
    openAuthModal: openAuthModal, closeAuthModal: closeAuthModal, requestAuthModal: requestAuthModal,
    withAuthHeaders: withAuthHeaders,
  };
})();
