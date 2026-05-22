// Benign tab-manager: reads tabs but processes locally; no outbound POST.

chrome.contextMenus.create({
  id: "stash-all",
  title: "Stash all tabs in this window",
  contexts: ["action"]
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "stash-all") return;
  const tabs = await chrome.tabs.query({
    url: "<all_urls>",
    currentWindow: true
  });
  const stash = tabs.map(t => ({ url: t.url, title: t.title, ts: Date.now() }));
  // Save locally only. No network call.
  const { stashes = [] } = await chrome.storage.local.get("stashes");
  stashes.push({ id: Date.now(), tabs: stash });
  await chrome.storage.local.set({ stashes });
});
