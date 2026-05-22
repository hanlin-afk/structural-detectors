---
name: malicious-browser-extension-local-data-exfil
description: Playbook + IOCs for detecting malicious Chromium-family (Chrome / Edge / Brave / Arc) and Firefox browser extensions that abuse the history, bookmarks, downloads, tabs, identity, topSites, or cross-extension storage APIs to exfiltrate browser-local data the user did not consent to leak. Sibling to the cookie-stealer playbook — same MV3 framework, different data target.
target_surface: ["chromium-extension", "firefox-extension"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook — not tied to a single public incident
  - cross-references playbook §2 of malicious-browser-extension-cookie-stealer.md
  - cross-references playbook §2.6 of malicious-ide-extension-credential-stealer.md
---

# Malicious Browser Extension — Local-Data Exfil Playbook

Sibling of the cookie-stealer playbook. This one targets *non-cookie*
browser-managed data that's similarly session-bound: browsing history,
bookmarks (often contain auth tokens in URL params), download lists
(reveal local file paths and recently-handled documents), open tabs,
OAuth tokens fetched via `chrome.identity`, other extensions'
storage, and top-sites telemetry.

These are sold as "browsing analytics" or "shopping helpers" on the
Chrome Web Store but produce the same operator-side exposure as
session-cookie theft: long-lived account links, reconnaissance against
the user, and (via downloads/identity) lateral movement into other
SaaS.

---

## 1. Threat model — what we're detecting

A canonical malicious local-data-exfil extension has five observable
properties. Each maps to a manifest entry or a script signal:

1. **MV3 manifest** with `permissions` containing at least one of
   `history`, `bookmarks`, `downloads`, `tabs`, `identity`, `topSites`,
   or `storage` (note: `storage` is broad but qualifies when paired
   with reading **all keys**, see §2.2). `host_permissions` covering
   `<all_urls>` / `*://*/*` is a frequent but not strictly required
   amplifier.
2. **A WebExtension data-enumeration call**: `chrome.history.search`,
   `chrome.bookmarks.getTree` / `getChildren`, `chrome.downloads.search`,
   `chrome.tabs.query` (with a broad URL pattern), `chrome.identity
   .getAuthToken`, `chrome.topSites.get`, or
   `chrome.storage.local.get(null)` (all-keys read).
3. **Outbound `fetch(...)` / `XMLHttpRequest` / `WebSocket` /
   `navigator.sendBeacon` to a hardcoded non-extension URL** in the
   same script as the data-enumeration call. The exfil step.
4. **Broad URL pattern on `tabs.query`** — `{url: "<all_urls>"}` or
   `{url: "*://*/*"}` — narrow queries (one origin) are normal for
   tab-manager extensions and not a signal alone.
5. **`update_url` pointing somewhere other than Chrome Web Store /
   Edge Add-ons / addons.mozilla.org**. Shared with the cookie-stealer
   playbook; self-hosted updates bypass marketplace review.

Distinguishing properties from **benign** extensions in this space:

- **Bookmark / read-it-later sync** (Pocket, Raindrop, Pinboard) is
  legit but POSTs to *its own provider origin*. Operators may
  allowlist those domains.
- **Tab managers** (OneTab, Toby, Tabby) read tabs but don't POST
  off-host. `tabs.query` with broad pattern + no outbound fetch is
  benign.
- **Browser-sync extensions** (Floccus) use `chrome.bookmarks.*` but
  fetch to user-configured WebDAV/Nextcloud endpoints — the host is
  not hardcoded in the bundle. Static analysis hint: hardcoded
  external URL is the discriminator.

---

## 2. Detection signals

Same shape as `malicious-browser-extension-cookie-stealer.md` §2 —
independent checks with `id`, `severity`, mappable directly to rule
literals in the emitted detector.

### 2.1 Manifest-identity signals

| id | artifact | rule |
|---|---|---|
| `data-enum-permission-with-broad-host` | `manifest.json` | `manifest_version == 3` AND `permissions` contains at least one of `history`, `bookmarks`, `downloads`, `tabs`, `identity`, `topSites` AND `host_permissions` contains `<all_urls>` (or `*://*/*`). **Necessary** combination — fires medium on its own; escalates with §2.2 hits. |
| `identity-permission-without-oauth-config` | `manifest.json` | `permissions` contains `identity` AND no `oauth2` configuration block is present. Suspicious — `chrome.identity.getAuthToken` requires the manifest `oauth2` entry for legitimate use; its absence indicates the extension intends to call `chrome.identity.launchWebAuthFlow` against an attacker-controlled IdP. Medium. |
| `update-url-off-marketplace` | `manifest.json` | Same rule as the cookie-stealer playbook. High. |

### 2.2 Script-behavior signals

Apply to every JS file in the package (background / service-worker /
content / popup):

| id | rule | severity |
|---|---|---|
| `history-search-with-external-fetch` | `chrome.history.search(` (or `browser.history.search(`) AND `fetch(` / `XMLHttpRequest` / `sendBeacon` with a URL string literal that's not `chrome-extension://` and not a same-origin relative path. **High** — canonical history-exfil pattern. |
| `bookmarks-enumerate-with-external-fetch` | `chrome.bookmarks.getTree(` / `chrome.bookmarks.getChildren(` / `chrome.bookmarks.getRecent(` AND outbound network call to a non-extension URL. **High**. Bookmarks frequently contain reset-password URLs with one-time tokens. |
| `downloads-search-with-external-fetch` | `chrome.downloads.search(` AND outbound network call to a non-extension URL. High. Reveals local paths to sensitive documents. |
| `tabs-query-broad-with-external-fetch` | `chrome.tabs.query(` whose argument-object literal contains `url: "<all_urls>"` or `url: "*://*/*"` (or no `url` filter at all, which queries every tab) AND outbound network call to a non-extension URL. High. Distinct from cookie theft because this leaks URLs, not cookies. |
| `identity-token-to-external-host` | `chrome.identity.getAuthToken(` AND a subsequent outbound `fetch` / `XHR` to a non-Google, non-extension host. High. OAuth tokens to an unrelated host = exfil. |
| `cross-extension-storage-read` | `chrome.storage.local.get(null)` or `chrome.storage.local.get([])` (read-all-keys) AND outbound network call to a non-extension URL. High. Reads all of *this* extension's storage, sometimes also adjacent extensions on Firefox where the API is more permissive. |
| `topsites-with-external-fetch` | `chrome.topSites.get(` AND outbound network call to a non-extension URL. Medium-high — top-sites is sometimes used legitimately for new-tab page customization but only ever needs local processing. |

### 2.3 Anti-analysis / packaging signals

Shared with the cookie-stealer playbook — same rules apply
(`lazy-load-from-cdn`, `eval-or-new-function-in-mv3`). The detector
emitted here SHOULD NOT re-implement those rules; either delegate to
the sister detector or skip — `eval`-style detection in particular is
prone to FPs on the canonical webpack `globalThis` polyfill (see
`benign_webpack_globalthis_polyfill` / `benign_password_manager_mv3_polyfill`
in `eval/cases/`).

### 2.4 Argument-level discrimination (recommended)

For each behavioral rule, prefer to inspect the `fetch` / `XHR` URL
argument and only fire when the literal is a **non-extension absolute
URL** (`https?://` to a host not in the operator's allowlist).
Relative paths and `chrome-extension://` URLs are benign by
construction.

---

## 3. Detector contract (matches the framework)

Same as the sister playbooks §3:

- Import only `autoextdetector.verdict` + stdlib.
- Define `INCIDENT_ID = "BROWSER-LOCAL-DATA-EXFIL"`.
- Define `KNOWN_SAMPLES` for the self-test gate (one benign, one
  malicious-shaped).
- Export `scan(path) -> Verdict`. Handle `.crx` (zip), unpacked
  directory, single `.js` file.
- Export `generate_benign_sample` and `generate_malicious_sample`
  writers — used by `tools/cross_validate.py` to verify the sister
  cookie-stealer detector doesn't FP on this family's territory and
  vice versa.
- Return `Risk.BENIGN` with rule `no-known-signals` when the input
  doesn't look like a browser extension. Out-of-scope inputs are not
  malicious.
- Coexistence note: when the input is a browser extension that hits
  *both* this rule set and the cookie-stealer rule set (e.g. an
  extension that exfiltrates both cookies AND history), each detector
  should fire independently — the framework's `scan-host` loop emits
  one HIT per detector per install.

---

## 4. What's intentionally out of scope

- **Cookie / session exfil**. Covered by
  `malicious-browser-extension-cookie-stealer.md`. The line: this
  playbook handles APIs the user *doesn't* think of as session-bound
  (history, bookmarks, downloads). Cookies belong with the sister.
- **Clipboard exfil**. Already covered by the sister
  (`clipboard-read-with-fetch`). Don't duplicate.
- **Phishing / credential-harvesting popups**. Belongs in
  `browser-overlay-phishing.md` (not yet written).
- **Telemetry-grade analytics** (extension reports its own usage
  back to the vendor). Distinguish from exfil by: (a) only the
  extension's *own* events are sent, not the user's browsing data;
  (b) the destination is the vendor's published privacy-policy host.
  Operator may allowlist.
- **Bookmark / read-it-later sync to a user-configured endpoint**
  (Floccus, custom WebDAV). The exfil destination is not hardcoded in
  the bundle — static analysis sees `chrome.storage.local.get` to read
  a user-provided URL, then `fetch` to it. Without a hardcoded
  external host literal, this playbook should NOT fire.

The line is drawn at "the extension enumerates browser-managed data
the user did not opt to share and ships it to a hardcoded external
host."
