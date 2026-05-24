// Benign devtools panel: runs in the inspected tab's MAIN world to
// inspect React/Vue runtime state. Legitimate pattern.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type !== "INSPECT_REACT_STATE") return;
  chrome.scripting.executeScript({
    target: { tabId: chrome.devtools.inspectedWindow.tabId },
    world: "MAIN",
    func: () => {
      const root = document.getElementById("__next") || document.body;
      const reactKey = Object.keys(root).find(k => k.startsWith("__reactFiber"));
      return reactKey ? "react-detected" : "no-react";
    }
  }, (results) => {
    sendResponse({ ok: true, result: results && results[0] && results[0].result });
  });
  return true;
});
