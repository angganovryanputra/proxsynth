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
    if (st) { st.className = ""; st.textContent = "The key was removed from this browser."; }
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
          if (resp && resp.status === 401) openAuthModal("This server needs a key.");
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
    var modal = el("div", { id: "apiKeyAuthModal", class: "ds-modal", role: "dialog", "aria-modal": "true", "aria-label": "API key", style: { display: "none", zIndex: "10065" } });
    var input = el("input", { id: "apiKeyAuthInput", class: "ds-input", type: "password", autocomplete: "off" });
    var persist = el("input", { id: "apiKeyAuthPersist", type: "checkbox" });
    try { persist.checked = localStorage.getItem(PERSIST_FLAG) === "1"; } catch (e) { }
    var status = el("p", { id: "apiKeyAuthStatus", role: "status" });
    function say(text, cls) { status.className = cls || ""; status.textContent = text; }
    // The key is tried first, so a typing error does not close the dialog.
    function saveKey() {
      var candidate = String(input.value || "").trim();
      say("Checking the key", "ds-text-dim");
      save.disabled = true;
      nativeFetch("/api/projects", { headers: candidate ? { "X-Proxsynth-Key": candidate } : {} }).then(function (r) {
        if (r.status === 401 || r.status === 403) return say(candidate ? "The server does not accept this key." : "This server needs a key.", "ds-text-confirmed");
        if (!r.ok) return say("The server answered " + r.status + ". Try again in a moment.", "ds-text-confirmed");
        // setKey() dispatches "proxsynth-auth-changed"; the dashboard then reconnects REST and WebSocket.
        setKey(candidate, persist.checked);
        closeAuthModal();
      }).catch(function () { say("The server cannot be reached.", "ds-text-confirmed"); }).then(function () { save.disabled = false; });
    }
    var save = el("button", { type: "submit", class: "ds-btn ds-btn--primary" }, ["Use this key"]);
    var card = el("form", { class: "ds-modal__card", novalidate: "" }, [
      el("h2", { class: "ds-modal__title" }, ["API key"]),
      status,
      el("label", { class: "ds-field" }, [el("span", { text: "Key" }), input, el("small", { text: "The value of PROXSYNTH_API_KEY on the server." })]),
      el("label", { class: "ds-check" }, [persist, el("span", { text: "Remember on this device" })]),
      el("div", { class: "ds-modal__foot" }, [
        el("button", { type: "button", class: "ds-btn ds-btn--quiet ds-foot-start", onclick: function () { input.value = ""; clearKey(); } }, ["Forget the key"]),
        el("button", { type: "button", class: "ds-btn", onclick: function () { closeAuthModal(); } }, ["Cancel"]), save,
      ]),
    ]);
    card.addEventListener("submit", function (ev) { ev.preventDefault(); saveKey(); });
    modal.appendChild(card);
    modal.addEventListener("keydown", function (ev) { if (ev.key === "Escape") { ev.stopPropagation(); closeAuthModal(); } });
    document.body.appendChild(modal);
    return modal;
  }

  function openAuthModal(message) {
    if (!document.body) return;
    var m = ensureModal();
    if (m.style.display === "flex") return;   // Many requests fail at once; keep what is being typed.
    m.style.display = "flex";
    var st = document.getElementById("apiKeyAuthStatus");
    if (st) { st.className = ""; st.textContent = message || (getKey() ? "A key is stored. Enter another one to replace it." : "Only needed when the server was started with a key."); }
    var input = document.getElementById("apiKeyAuthInput");
    if (input) { input.value = getKey(); try { input.focus(); } catch (e) { } }
    document.dispatchEvent(new CustomEvent("proxsynth-auth-modal-open"));
  }

  function closeAuthModal() {
    var m = document.getElementById("apiKeyAuthModal");
    if (m) m.style.display = "none";
  }

  function requestAuthModal(message) { openAuthModal(message); }

  // The menu footer shows whether a key is stored (index.html binds apiKeySet).
  window.addEventListener("proxsynth-auth-changed", function () {
    var app = window.proxsynthAppInstance;
    if (app) app.apiKeySet = !!getKey();
  });

  window.proxsynthApi = {
    __installed: true,
    getKey: getKey, setKey: setKey, clearKey: clearKey,
    appendKey: appendKey, wsUrl: wsUrl, apiFetch: apiFetch,
    openAuthModal: openAuthModal, closeAuthModal: closeAuthModal, requestAuthModal: requestAuthModal,
    withAuthHeaders: withAuthHeaders,
  };
})();
