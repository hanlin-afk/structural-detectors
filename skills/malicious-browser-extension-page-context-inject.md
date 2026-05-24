---
name: malicious-browser-extension-page-context-inject
description: Playbook + IOCs for MV3 browser extensions that abuse chrome.scripting.executeScript with world="MAIN" to inject code into the page's own JS context, bypassing the extension's isolated world and the page's CSP. Catches extensions that splice keyloggers, web-app overlay phishing, or wallet-injection payloads into banking, SSO, and crypto-wallet web apps.
target_surface: ["chromium-extension"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - MDN: chrome.scripting.executeScript world option (Chrome 95+, MV3-specific)
  - GHSA: MAIN-world injection abuse advisories 2024-2026
---

# Malicious Browser Extension — Page-Context Injection Playbook

MV3 deliberately runs content scripts in an *isolated world* so an
extension cannot interfere with page JS. The `world: "MAIN"` option of
`chrome.scripting.executeScript` opts out of that isolation: the
injected code runs in the page's own JS context, sharing window /
document / fetch / localStorage with the page. That's exactly the
power needed to hook `fetch` to intercept POSTs, overwrite
`window.crypto.subtle` to capture wallet keys, or attach event
listeners to bank login forms.

Legitimate uses exist (in-page debugger / dev-tool extensions) but
they're a small minority and easy to allowlist.

---

## 1. Threat model

A canonical page-context-injection attacker has these properties:

1. **MV3 manifest** with `permissions` containing `scripting` AND
   `host_permissions` covering banking / SSO / crypto-wallet origins —
   often `<all_urls>` to maximize reach.
2. **A call to `chrome.scripting.executeScript(...)` with `world:
   "MAIN"`** in background JS.
3. **The script payload is hardcoded** — either `func:` is a function
   literal with suspicious behavior, or `files:` references a bundle
   resource that, on inspection, contains keylogger / form-scraper /
   wallet-hook code.

---

## 2. Detection signals

### 2.1 Manifest-identity signals

| id | rule | severity |
|---|---|---|
| `scripting-permission-with-broad-host` | `permissions` contains `scripting` AND `host_permissions` contains `<all_urls>` or `*://*/*`. Necessary precondition; medium on its own. | medium |

### 2.2 Script-behavior signals

| id | rule | severity |
|---|---|---|
| `executescript-main-world` | `chrome.scripting.executeScript(...)` is called with an arg object literal that contains `world: "MAIN"` (or `world: 'MAIN'`). Plain presence with no allowlist of legitimate dev-tool patterns. | high |
| `executescript-main-world-with-form-scrape` | the MAIN-world call AND the same JS file contains hooks against `input[type="password"]`, `addEventListener('submit'`, `form.querySelector('input')`, or `document.forms`. | high |
| `executescript-main-world-with-wallet-hook` | the MAIN-world call AND references to `window.ethereum`, `window.solana`, `window.tronWeb`, `eth_sendTransaction`, or `eth_signTypedData_v4`. | high |
| `executescript-main-world-with-fetch-override` | the MAIN-world call AND a payload that contains `window.fetch =` / `XMLHttpRequest.prototype.open =` / `Object.defineProperty(window,'fetch'`. | high |

### 2.3 Argument-level discrimination

- The `world: "MAIN"` literal must appear in the same `executeScript`
  argument object, not just anywhere in the file. (Avoid matching
  `world: "MAIN"` strings in unrelated comments.)
- If the `target.tabId` is `chrome.devtools.inspectedWindow.tabId`,
  exempt — that's a devtools-panel pattern and is a real use case.

---

## 3. Detector contract

Standard. `INCIDENT_ID = "BROWSER-EXT-PAGE-CONTEXT-INJECT"`.

---

## 4. Out of scope

- Content scripts declared via `content_scripts` in manifest. Those
  run in an isolated world by default; the threat described here is
  specifically about opting out via `world: "MAIN"`.
- Dev-tools panel extensions that call `executeScript` against
  `chrome.devtools.inspectedWindow.tabId`. Real legit use.
- Extensions that inject into the MAIN world but only for legitimate
  page-API polyfilling. These are rare and operator can allowlist by
  extension id.
