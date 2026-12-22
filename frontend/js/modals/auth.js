/* Proxsynth Auth modal helper module (P3 modularization).
   Thin wrapper around core/api.js so views can share one auth entry point. */
(function () {
  if (window.proxsynthAuth) return;
  function api() { return window.proxsynthApi || null; }
  window.proxsynthAuth = {
    open: function (msg) { if (api()) api().openAuthModal(msg); },
    close: function () { if (api()) api().closeAuthModal(); },
    hasKey: function () { return !!(api() && api().getKey()); },
    clearKey: function () { if (api()) api().clearKey(); },
    getKey: function () { return api() ? api().getKey() : ""; },
  };
})();
