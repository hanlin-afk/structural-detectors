---
name: malicious-browser-extension-webhook-exfil
description: Playbook + IOCs for detecting malicious Chromium-family and Firefox extensions that exfiltrate via consumer-grade webhook services (Discord, Telegram bots, Zapier catch-hooks, generic webhook.site). The single highest-frequency exfil channel in Chrome Web Store / Edge Add-ons takedowns 2024-2026. Sibling of the cookie-stealer and local-data-exfil playbooks; this one targets the *destination* shape rather than the *source* shape.
target_surface: ["chromium-extension", "firefox-extension"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - GHAD / OSV: malicious-package advisories tagged with Discord webhook / Telegram bot exfil 2024-2026
  - cross-references playbook section 2.2 of malicious-browser-extension-cookie-stealer.md
---

# Malicious Browser Extension — Webhook Exfil Playbook

This playbook targets the *destination* of an extension's outbound
traffic. While the sibling playbooks target the data-enumeration side
(cookies, history, bookmarks, etc.), this one fires on the
counterparty: a request to a consumer webhook service whose only
plausible reason to exist in an extension's bundle is to receive
exfiltrated data. Webhook endpoints don't require attacker
infrastructure, they don't need a domain registration, and they
inherit the TLS reputation of their host service — that's why they
dominate 2024–2026 takedown listings.

---

## 1. Threat model

A request to a consumer webhook endpoint from a browser extension is
almost always exfil. The endpoint shapes that qualify:

- **Discord webhooks**: `https://discord.com/api/webhooks/<id>/<token>`
  and the `discordapp.com` / `canary.discord.com` aliases.
- **Telegram bot API**: `https://api.telegram.org/bot<token>/sendMessage`
  (and `sendDocument`, `sendPhoto`).
- **Zapier catch-hooks**: `https://hooks.zapier.com/hooks/catch/<id>/<key>/`.
- **Microsoft Teams / Slack incoming webhooks**:
  `https://*.webhook.office.com/webhookb2/...`,
  `https://hooks.slack.com/services/...`.
- **Public throwaway logging endpoints**: `webhook.site`,
  `requestbin.com`, `pipedream.com/e/`, `ngrok-free.app/webhook/...`,
  `eo*.<random>.com` (Pipedream burner).
- **IFTTT Maker webhooks**: `https://maker.ifttt.com/trigger/.../with/key/...`.

A browser extension legitimately needs none of these. Their presence
in an extension's JS bundle is a strong, near-binary signal.

Distinguishing legitimate cases (rare but real):
- A *team-collaboration extension* may use Slack/Teams hooks as a
  user-configured destination. Static check: if the URL is built from
  `chrome.storage` or `chrome.identity` reads (user-configured), not
  a hardcoded literal, do NOT fire. The exfil shape is *literal* host
  + path baked into the bundle.

---

## 2. Detection signals

### 2.1 Manifest-identity signals

| id | rule | severity |
|---|---|---|
| `update-url-off-marketplace` | Shared with sister playbooks. Same logic. | high |

### 2.2 Script-behavior signals

Each rule fires when an outbound-network call (`fetch`,
`XMLHttpRequest`, `WebSocket`, `navigator.sendBeacon`) appears in a
JS file with a URL string literal matching the shape:

| id | URL host match | severity |
|---|---|---|
| `discord-webhook-exfil` | `discord(app)?\.com/api/webhooks/` | high |
| `telegram-bot-exfil` | `api\.telegram\.org/bot[0-9A-Za-z:_-]+/(send|getMe)` | high |
| `zapier-catch-hook-exfil` | `hooks\.zapier\.com/hooks/catch/` | high |
| `slack-incoming-webhook-exfil` | `hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/` | high |
| `teams-incoming-webhook-exfil` | `*\.webhook\.office\.com/webhookb2/` | high |
| `ifttt-maker-webhook-exfil` | `maker\.ifttt\.com/trigger/.+/with/key/` | high |
| `throwaway-logger-exfil` | `webhook\.site/`, `requestbin\.com/`, `pipedream\.com/e/`, `*.ngrok-free\.app/webhook/` | high |

### 2.3 Argument-level discrimination

The URL literal must be **hardcoded** in the JS source — i.e. appear
as a string literal, not constructed from a runtime variable or
fetched from storage. The detector should treat as benign the case
where the URL is read from `chrome.storage.local.get` or
`chrome.identity` (user-configured destinations).

---

## 3. Detector contract

Same as sister playbooks section 3. `INCIDENT_ID =
"BROWSER-EXT-WEBHOOK-EXFIL"`. Returns `Risk.MALICIOUS` on any of the
above behavioral rules firing; otherwise `Risk.BENIGN` with a
`no-known-signals` rule string.

Coexistence: an extension may fire both this detector and the
cookie/local-data sibling — they describe different aspects (the
exfil source vs the exfil destination) and should both record.

---

## 4. Out of scope

- Outbound traffic to **first-party vendor backends**
  (`api.<extension-name>.com`). The vendor controls the host; reputation
  is bound to them, not a public service.
- **Slack/Teams hooks read from `chrome.storage`** as user-configured
  destinations (genuine team-collaboration extensions). The hardcoded-literal
  requirement excludes these.
- **Sentry / Honeycomb / Datadog** error-reporting endpoints. Those
  are observability hosts that ship strings (not user data) — different
  threat class. Add to the host allowlist.
