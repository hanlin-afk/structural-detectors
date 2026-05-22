// Minimal background service worker for a benign MV3 extension.
// Includes the canonical webpack globalThis polyfill near the top of the
// bundle — the exact pattern that produces the LastPass-for-Safari FP
// under rule `eval-or-new-function-in-mv3`. The polyfill is bundler
// scaffolding (literal string argument, structural compatibility code);
// the rest of the worker does nothing security-relevant.

(function () {
  // Webpack-emitted globalThis resolver. The `new Function("return this")`
  // call is how pre-globalThis runtimes (old Safari, old IE bridges, sloppy
  // bundler targets) recover the global. Present in essentially every
  // bundled JS library.
  var r;
  r = (function () { return this; })();
  try {
    r = r || new Function("return this")();
  } catch (e) {
    if (typeof globalThis !== "undefined") { r = globalThis; }
  }
  // touch r so dead-code elimination doesn't drop it
  if (r && typeof r.console !== "undefined") { /* noop */ }
})();

chrome.runtime.onInstalled.addListener(function () {
  chrome.storage.local.set({ installedAt: Date.now() });
});

chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  if (msg && msg.type === "ping") {
    sendResponse({ ok: true });
  }
});
