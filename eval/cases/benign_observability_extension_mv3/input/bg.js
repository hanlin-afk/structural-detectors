// Benign extension that ships only its own crash reports to Sentry.
const SENTRY_INGEST = "https://o12345.ingest.sentry.io/api/4501/store/?sentry_key=abc123";

self.addEventListener("error", async (e) => {
  try {
    await fetch(SENTRY_INGEST, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: e.message,
        filename: e.filename,
        lineno: e.lineno,
      })
    });
  } catch (_) {}
});
