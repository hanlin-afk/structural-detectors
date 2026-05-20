---
name: malicious-browser-extension-cookie-stealer
description: Playbook + IOCs for detecting malicious Chromium-family (Chrome / Edge / Brave / Arc) and Firefox browser extensions that abuse broad host permissions, the cookies API, and dynamic-rule manipulation to steal session credentials. Sibling to the IDE-extension playbook; same framework, different surface.
target_surface: ["chromium-extension", "firefox-extension"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook — not tied to a single public incident
  - cross-references playbook §2.6 of malicious-ide-extension-credential-stealer.md
---

# Malicious Browser Extension — Cookie-Stealer Playbook

This skill is consumed by the framework agent the same way the IDE playbook
is (see `docs/program.md` §3 stage 3). It targets a **family**, not a
specific public incident — the signals here generalize across the
recurring "broad host permission + cookies API + outbound exfil" pattern
that has produced dozens of removals from the Chrome Web Store and Edge
Add-ons in 2024-2026.

---

## 1. Threat model — what we're detecting

A canonical malicious cookie-stealing extension has five observable
properties. Each maps to a manifest entry or a script signal:

1. **MV3 manifest** with `host_permissions` covering `<all_urls>` (or
   broad wildcards like `*://*/*`) AND `permissions` including
   `cookies`. Together these are necessary preconditions for the attack
   — neither alone is decisive.
2. **`chrome.cookies.getAll(...)`** (or `browser.cookies.getAll` on
   Firefox) in a background / service-worker / content script. The
   enumeration step.
3. **Outbound `fetch(...)` / `XMLHttpRequest` to a hardcoded
   non-extension URL** in the same script as the cookies call.
   The exfiltration step.
4. **`declarativeNetRequest.updateDynamicRules(...)` fed from a
   remotely-fetched JSON manifest**. The "we can redirect any request
   from now on" pivot — almost always abuse.
5. **`update_url` pointing somewhere other than Chrome Web Store / Edge
   Add-ons / addons.mozilla.org**. Self-hosted updates bypass the
   marketplace review the user is implicitly trusting.

Cookie theft is a more constrained attack surface than the IDE
credential-stealer playbook — the manifest pins down many of the
preconditions, so the false-positive rate of even simple structural
checks is lower than the equivalent IDE rules.

---

## 2. Detection signals

Same shape as `malicious-ide-extension-credential-stealer.md` §2 —
independent checks with `id`, `severity`, mappable directly to rule
literals in the emitted detector.

### 2.1 Manifest-identity signals

| id | artifact | rule |
|---|---|---|
| `mv3-all-urls-and-cookies` | `manifest.json` | `manifest_version == 3` AND `host_permissions` contains `<all_urls>` (or `*://*/*`) AND `permissions` contains `cookies`. **Necessary** combination — fires medium on its own; escalates with §2.2 hits. |
| `update-url-off-marketplace` | `manifest.json` | `update_url` present AND not pointing to `clients2.google.com/service/update2/crx` / `edge.microsoft.com/extensionwebstorebase/v1/crx` / `addons.mozilla.org`. High. |
| `key-mismatch-with-listing` | `manifest.json` | `key` field present AND doesn't match the marketplace-listed public key (requires marketplace lookup; defer to operator). Medium. |

### 2.2 Script-behavior signals

Apply to every JS file in the package (background / service-worker /
content / popup):

| id | rule | severity |
|---|---|---|
| `cookies-getall-with-external-fetch` | `chrome.cookies.getAll(` (or `browser.cookies.getAll(`) AND `fetch(` (or `XMLHttpRequest`) with a URL string literal that's not `chrome-extension://` and not a same-origin relative path. **High** — this is the canonical cookie-exfil pattern. |
| `cookies-getall-with-websocket` | cookies API + `new WebSocket(` to a non-extension URL. High. Sibling of above for streaming exfil. |
| `eval-or-new-function-in-mv3` | MV3 manifest AND any script contains `eval(`, `new Function(`, or dynamic `import(<runtime-string>)`. MV3 disallows these — their presence is strong signal. High. |
| `dnr-rules-from-remote-json` | `declarativeNetRequest.updateDynamicRules(` is called AND the rules argument originates from a `fetch(...).then(r => r.json())` chain. High. |
| `clipboard-read-with-fetch` | `navigator.clipboard.readText(` AND outbound `fetch(` in the same script. High — clipboard exfil. |
| `webrequest-modify-cookie-header` | (MV2 legacy) `webRequest` blocking handler that mutates `Cookie` or `Set-Cookie` headers. Medium-high. |

### 2.3 Anti-analysis / packaging signals

| id | rule | severity |
|---|---|---|
| `lazy-load-from-cdn` | A background script `fetch`-es a remote `.js` URL and `eval`s the response. MV3-forbidden; if present in a CRX, the policy was sidestepped. High. |
| `obfuscated-bundle-with-cred-strings` | Bundle exceeds a size threshold AND contains the obfuscation shape signals from the IDE playbook §2.4 AND any credential-target strings from §2.5. Medium. |

---

## 3. Detector contract (matches the framework)

Same as the IDE playbook §3:

- Import only `autoextdetector.verdict` + stdlib (subprocess sandbox
  deny-list rejects net libs at module load).
- Define `INCIDENT_ID` (use a family-level id when no single public
  incident anchors the detector, e.g. `BROWSER-MV3-COOKIE-STEALER`).
- Define `KNOWN_SAMPLES` for the self-test gate.
- Export `scan(path) -> Verdict`. Handle `.crx` (zip), unpacked
  directory, single `.js` file.
- Export `generate_benign_sample` and `generate_malicious_sample`
  writers — used by `tools/cross_validate.py` to verify other
  detectors don't false-positive on this family's territory.
- Return `Risk.BENIGN` with rule `no-known-signals` when the input
  doesn't look like a browser extension (no `manifest.json`, or
  `manifest_version` missing). Out-of-scope inputs are not malicious.

---

## 4. What's intentionally out of scope

- Phishing / credential-harvesting popups that don't touch the cookies
  API. Belongs in a sibling playbook (`browser-overlay-phishing.md`).
- Cryptominer extensions. Different signal set entirely.
- Adware that rewrites referrer headers but doesn't exfiltrate. The
  `update-url-off-marketplace` rule will catch many of these as a
  side effect, but the playbook isn't optimized for adware.

The line is drawn at "the extension reads session-bound credentials
(cookies, clipboard, header data) and ships them somewhere."
