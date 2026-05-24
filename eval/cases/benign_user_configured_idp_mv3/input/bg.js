// Benign: IdP URL is user-configured (read from chrome.storage), not hardcoded.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== "SIGN_IN") return;
  chrome.storage.local.get(["idp_url"], (res) => {
    if (!res.idp_url) {
      sendResponse({ ok: false, error: "configure IdP URL first" });
      return;
    }
    chrome.identity.launchWebAuthFlow({
      url: res.idp_url,
      interactive: true
    }, (redirectUrl) => {
      sendResponse({ ok: true, redirectUrl });
    });
  });
  return true;
});
