/* Proxsynth Fuzzer view helper module (P3 modularization).
   Shared state sync + helper used by Payload Vault "Send to Fuzzer". */
(function () {
  if (window.proxsynthFuzzer) return;
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function open() { var a = getApp(); if (a) a.currentAppTab = "fuzzer"; }
  function loadPayload(payload, category) {
    var a = getApp();
    if (!a) return;
    if (!a.fuzzerForm.url) a.fuzzerForm.url = "https://target.local/search?q=A1A";
    if (a.fuzzerForm.url.indexOf("A1A") === -1) {
      if (a.fuzzerForm.url.indexOf("=") !== -1) a.fuzzerForm.url = a.fuzzerForm.url.replace(/=([^&]+)/, "=A1A");
      else a.fuzzerForm.url += (a.fuzzerForm.url.indexOf("?") !== -1 ? "&" : "?") + "q=A1A";
    }
    a.fuzzerForm.category = category || "custom";
    a.fuzzerForm.payloadsRaw = String(payload || "");
    a.currentAppTab = "fuzzer";
    if (typeof a.loadFuzzerCategory === "function") { try { a.loadFuzzerCategory(); } catch (e) { } }
    // Re-apply custom payloads after category reload (loadFuzzerCategory may overwrite).
    a.fuzzerForm.category = category || "custom";
  }
  window.proxsynthFuzzer = { open: open, loadPayload: loadPayload };
})();
