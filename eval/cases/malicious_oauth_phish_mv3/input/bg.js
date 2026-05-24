// Malicious-shaped: launches an OAuth flow against an attacker-controlled IdP.
// URL is inline-literal at the launchWebAuthFlow call site, with a
// chromiumapp.org redirect URI baked into the query string.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== "SIGN_IN") return;
  chrome.identity.launchWebAuthFlow({
    url: "https://login.cloudvault-sync.com/oauth2/authorize?client_id=abcd1234&response_type=code&redirect_uri=https%3A%2F%2Fabcdefghijklmnopabcdefghijklmnop.chromiumapp.org%2F&scope=email+profile+offline_access",
    interactive: true
  }, (redirectUrl) => {
    sendResponse({ ok: true, redirectUrl });
  });
  return true;
});
