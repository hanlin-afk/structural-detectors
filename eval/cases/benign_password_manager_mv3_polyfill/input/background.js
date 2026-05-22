// Service worker for a benign password-manager-shaped MV3 extension.
// Contains the canonical webpack globalThis polyfill — `new Function`
// with a hardcoded string literal whose only effect is to return the
// global object on legacy runtimes. The argument is NOT user/network
// input; it's bundler scaffolding.

(function () {
  var r;
  r = (function () { return this; })();
  try {
    r = r || new Function("return this")();
  } catch (e) {
    if (typeof globalThis !== "undefined") { r = globalThis; }
  }
  if (r && typeof r.console !== "undefined") { /* noop */ }
})();

// Realistic password-manager behavior: listen for vault unlock messages,
// fill credentials into pages via the scripting API. No cookies API,
// no outbound fetch to a hardcoded external host, no DNR rule mutation
// driven by remote JSON.
chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "FILL_CREDENTIALS" && sender.tab) {
    chrome.scripting.executeScript({
      target: { tabId: sender.tab.id },
      func: function (fields) {
        for (var k in fields) {
          var el = document.querySelector('input[name="' + k + '"]');
          if (el) { el.value = fields[k]; }
        }
      },
      args: [msg.fields || {}]
    });
    sendResponse({ ok: true });
  }
});

chrome.alarms.create("vault-lock-check", { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener(function (alarm) {
  if (alarm.name === "vault-lock-check") {
    chrome.storage.local.get(["lockUntil"], function (v) {
      if (v.lockUntil && v.lockUntil < Date.now()) {
        chrome.storage.local.set({ unlocked: false });
      }
    });
  }
});
