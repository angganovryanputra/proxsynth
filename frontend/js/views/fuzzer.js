/* Proxsynth Fuzzer view helper module (P3 modularization).
   Shared state sync + helper used by Payload Vault "Send to Fuzzer". */
(function () {
  if (window.proxsynthFuzzer) return;
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function open() { var a = getApp(); if (a) a.currentAppTab = "fuzzer"; }
  var FUZZ_MARKER = "\u00a7PAYLOAD\u00a7";

  function ensureFuzzerMarker(url) {
    var targetUrl = String(url || "").trim();
    if (!targetUrl) return "https://target.local/search?q=" + FUZZ_MARKER;
    if (targetUrl.indexOf(FUZZ_MARKER) !== -1) return targetUrl;
    var first = targetUrl.indexOf("\u00a7");
    if (first !== -1 && targetUrl.indexOf("\u00a7", first + 1) !== -1) return targetUrl;
    if (targetUrl.indexOf("=") !== -1) return targetUrl.replace(/=([^&]+)/, "=" + FUZZ_MARKER);
    return targetUrl + (targetUrl.indexOf("?") !== -1 ? "&" : "?") + "q=" + FUZZ_MARKER;
  }

  function loadPayload(payload) {
    var a = getApp();
    if (!a) return;
    a.fuzzerForm.url = ensureFuzzerMarker(a.fuzzerForm.url);
    // "custom" keeps this payload. Any other category would load its own list over it.
    a.fuzzerForm.category = "custom";
    a.fuzzerForm.payloadsRaw = String(payload || "");
    a.currentAppTab = "fuzzer";
  }
  window.proxsynthFuzzer = { open: open, loadPayload: loadPayload };
})();
