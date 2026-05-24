---
name: malicious-browser-extension-oauth-phish
description: Playbook + IOCs for detecting browser extensions that abuse chrome.identity.launchWebAuthFlow against attacker-controlled IdPs, presenting a "Sign in with X" UX inside the extension popup and capturing credentials or OAuth codes for an unrelated host. Sibling to the local-data-exfil playbook (which targets the *result-handoff* identity.getAuthToken flow); this playbook targets the *initiation* side.
target_surface: ["chromium-extension"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - GHAD: GHSA advisories tagged with "launchWebAuthFlow" abuse 2024-2026
---

# Malicious Browser Extension — OAuth Phishing Playbook

`chrome.identity.launchWebAuthFlow` opens a tightly-scoped browser
window pointing at an OAuth authorize endpoint, then captures the
redirect URL. It's the canonical "sign in with Google" flow for
legitimate extensions. Malicious variants point it at an
*attacker-controlled* IdP, presenting a polished phishing prompt with
the extension's name in the chrome itself — high-trust UX that's
difficult for end users to distinguish from a real login.

---

## 1. Threat model

A canonical OAuth-phishing extension has these properties:

1. **MV3 manifest** with `permissions` containing `identity`.
2. **A call to `chrome.identity.launchWebAuthFlow`** in background or
   popup JS, passing a hardcoded URL.
3. **The URL's host is not on a known-IdP allowlist**:
   `accounts.google.com`, `login.microsoftonline.com`,
   `appleid.apple.com`, `github.com`, `login.salesforce.com`,
   `login.okta.com`, `auth0.com`, `*.auth0.com`, `*.okta.com`,
   `*.oktapreview.com`, `*.b2clogin.com`, `*.onelogin.com`.
4. **The redirect_uri is the extension's own redirect**
   (`https://<ext_id>.chromiumapp.org/`) — i.e. the response code lands
   back in the extension's hands, not in a browser tab the user
   controls.

(4) is the signal that this is *active credential capture* rather than
a benign third-party-sign-in integration.

---

## 2. Detection signals

### 2.1 Manifest-identity signals

| id | rule | severity |
|---|---|---|
| `identity-permission-without-oauth-config` | `permissions` contains `identity` AND no `oauth2` block in the manifest. Same as the local-data-exfil playbook section 2.1; reuse the literal. | medium |

### 2.2 Script-behavior signals

| id | rule | severity |
|---|---|---|
| `launchwebauthflow-to-non-idp-host` | `chrome.identity.launchWebAuthFlow(` is called AND its `url:` argument is a hardcoded literal whose host is NOT on the IdP allowlist above. | high |
| `launchwebauthflow-redirect-back-to-extension` | same call AND a `<ext_id>.chromiumapp.org` redirect URI string appears in the same file. Combined with the non-IdP host check, it's near-binary signal. | high |

### 2.3 Argument-level discrimination

- The `url:` value must be a string literal. If it's constructed from
  `chrome.storage` reads or `chrome.runtime.getURL`, treat as benign
  (user-configured IdP — rare but real for enterprise SSO extensions).
- If the OAuth `client_id` query parameter in the literal URL contains
  text like `local`, `test`, `dev`, `127.0.0.1`, or `localhost`, also
  treat as benign — those are dev-mode flows, not production phishing.

---

## 3. Detector contract

Standard. `INCIDENT_ID = "BROWSER-EXT-OAUTH-PHISH"`.

Coexistence: an extension that BOTH abuses `launchWebAuthFlow` (phishing
*input*) AND uses `getAuthToken` then POSTs the token off-host (token
*exfil*) will fire both this detector and `BROWSER-LOCAL-DATA-EXFIL`'s
`identity-token-to-external-host` rule.

---

## 4. Out of scope

- Extensions that launch `launchWebAuthFlow` against their own backend
  (`auth.<vendor>.com`) using a vendor-issued client_id. The
  hardcoded-non-IdP check excludes most but the operator may want a
  per-vendor allowlist.
- Phishing via plain page navigation (`window.open('https://fake-google.com')`).
  That's a content-script / popup-overlay shape — different playbook.
