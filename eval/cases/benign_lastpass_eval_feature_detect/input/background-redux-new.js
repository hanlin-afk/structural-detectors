// CSP capability probe: does this environment permit dynamic code?
// A no-op `new Function("")` is constructed inside try/catch purely to
// feature-detect; nothing is evaluated. Observed in LastPass for Safari.
function cspAllowsEval() {
  if (navigator?.userAgent?.includes("Cloudflare")) return false;
  try { return new Function(""), true; } catch (e) { return false; }
}

const supportsDynamic = cspAllowsEval();

// Legitimate password-manager work: read this extension's own session
// cookie for the vault domain and keep it in extension storage. No
// outbound fetch of cookie data to a non-extension URL.
chrome.cookies.get({ url: "https://vault.example.com", name: "session" }, (c) => {
  chrome.storage.local.set({ hasSession: Boolean(c), supportsDynamic });
});
