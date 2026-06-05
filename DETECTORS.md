# Detectors

This file documents every detector currently shipped in `detectors/`,
the threat class it targets, where its rules come from, and its
current eval-corpus status.

A detector is a Python module under `detectors/<INCIDENT_ID>/current.py`
(a symlink to a timestamped snapshot). Each module exports `scan(path)
-> Verdict` and a few sample-writer helpers. The framework loads them
all and runs each against every install discovered by
`surfaces.probe_all()` — see `ECOSYSTEMS.md` for the surface map.

For the loop that produced these detectors — skill → synth → validate
→ repair → journal — see `METHODOLOGY.md`.

---

## Status overview

| Incident ID | Surface family | Eval corpus | Last journal status |
|---|---|---|---|
| `BROWSER-MV3-COOKIE-STEALER` | chromium-extension, safari-webext | 6/6 (precision 1.0) | clean |
| `BROWSER-LOCAL-DATA-EXFIL` | chromium-extension, safari-webext | 6/6 (precision 1.0) | clean |
| `BROWSER-EXT-WEBHOOK-EXFIL` | chromium-extension, safari-webext | 5/5 (precision 1.0) | clean |
| `BROWSER-EXT-OAUTH-PHISH` | chromium-extension | 5/5 (precision 1.0) | clean |
| `BROWSER-EXT-PAGE-CONTEXT-INJECT` | chromium-extension | 5/5 (precision 1.0) | clean |
| `IDE-EXT-NATIVE-MESSAGING-EXFIL` | vscode-family extension | 5/5 (precision 1.0) | clean |
| `NX-CONSOLE-2026-05` | vscode-family extension | 6/6 (precision 1.0, recall 1.0) | clean |
| `NPM-PKG-POSTINSTALL-EXFIL` | npm-global, pnpm-global, yarn-global | 12/12 (precision 1.0) | clean |
| `NPM-PKG-WALLET-DRAIN` | npm-global, pnpm-global, yarn-global | 8/8 (precision 1.0) | clean |
| `PYPI-PKG-SETUP-OR-PTH-HOOK` | pypi-global, pypi-user | 8/8 (precision 1.0) | clean |
| `PYPI-PKG-WEBHOOK-EXFIL` | pypi-global, pypi-user | 5/5 (precision 1.0) | clean |
| `PYPI-PKG-REVERSE-SHELL` | pypi-global, pypi-user | 8/8 (precision 1.0) | clean |
| `CRATES-BUILD-SCRIPT-EXFIL` | crates-registry-src | 9/9 (precision 1.0) | clean |
| `AI-CONFIG-PROMPT-INJECTION` | ai-config | 6/6 (precision 1.0) | clean |

Run `python3 -m autoextdetector scan-host --plain` to validate this
table against the journal end-to-end on any machine.

---

## Browser-extension family

### BROWSER-MV3-COOKIE-STEALER

The original family detector. Catches Chromium-family and Firefox MV3
extensions whose JS bundles call `chrome.cookies.getAll` and POST the
result to a non-extension URL, or that update `declarativeNetRequest`
rules from a remotely-fetched JSON manifest, or that pair MV3 +
`new Function(<non-polyfill arg>)`.

| Rule id | Signal |
|---|---|
| `cookies-getall-with-external-fetch` | `chrome.cookies.getAll(` + outbound `fetch`/XHR to an absolute non-extension URL in the same script |
| `eval-or-new-function-in-mv3` | MV3 + `eval(<arg>)` / `new Function(<arg>)` whose argument is NOT the canonical webpack `globalThis` polyfill literal, NOT a no-arg call, and NOT an empty/whitespace-only literal (`new Function("")` — a no-op CSP feature-detection probe) |
| `dnr-rules-from-remote-json` | `declarativeNetRequest.updateDynamicRules(` fed from a `fetch(...).then(r => r.json())` chain |
| `clipboard-read-with-fetch` | `navigator.clipboard.readText(` + outbound `fetch` in the same script |
| `update-url-off-marketplace` | Manifest `update_url` not on Chrome Web Store / Edge / Firefox AMO |

**Iteration history (4 attempts in journal):** baseline →
manifest-precondition tightening → argument-level inspection (drops
webpack `globalThis` polyfill from the eval rule) → empty-literal
exemption (drops the `new Function("")` CSP feature-detection probe).

**Real-world finding:** LastPass for Safari v4.153.1 shipped a
`try { new Function(""); } catch {…}` capability probe that a host scan
flagged; the empty-literal exemption clears it. Verified `hits=0` on a
real install.

---

### BROWSER-LOCAL-DATA-EXFIL

Sibling of the cookie-stealer playbook for *non-cookie* browser data —
history, bookmarks, downloads, tabs, identity tokens, topSites,
all-keys storage.

| Rule id | Signal |
|---|---|
| `history-search-with-external-fetch` | `chrome.history.search(` + outbound POST to non-extension URL |
| `bookmarks-enumerate-with-external-fetch` | `chrome.bookmarks.getTree`/`getChildren` + outbound |
| `downloads-search-with-external-fetch` | `chrome.downloads.search(` + outbound |
| `tabs-query-broad-with-external-fetch` | `chrome.tabs.query({url: "<all_urls>"})` + outbound. Requires *explicit* broad URL literal — empty-args and no-url-key forms (`{active: true, ...}`) are exempt to avoid LastPass-shape FPs |
| `identity-token-to-external-host` | `chrome.identity.getAuthToken(` + outbound to non-Google host |
| `cross-extension-storage-read` | `chrome.storage.local.get(null)` (read-all-keys) + outbound |
| `topsites-with-external-fetch` | `chrome.topSites.get(` + outbound |

**Iteration history (4 attempts):** baseline (crashed on
Verdict-schema slip) → fix-crash → tighten (over-corrected, rolled
back) → hand-tightened final.

---

### BROWSER-EXT-WEBHOOK-EXFIL

Targets the *destination* of exfil traffic — consumer-grade webhook
services. The single most common destination class in 2024-2026 CWS
takedown listings.

| Rule id | URL host class |
|---|---|
| `discord-webhook-exfil` | `discord(app)?.com/api/webhooks/` |
| `telegram-bot-exfil` | `api.telegram.org/bot.../sendMessage` |
| `zapier-catch-hook-exfil` | `hooks.zapier.com/hooks/catch/` |
| `slack-incoming-webhook-exfil` | `hooks.slack.com/services/T*/B*/` |
| `teams-incoming-webhook-exfil` | `*.webhook.office.com/webhookb2/` |
| `ifttt-maker-webhook-exfil` | `maker.ifttt.com/trigger/.../with/key/` |
| `throwaway-logger-exfil` | `webhook.site/`, `requestbin.com/`, `pipedream.com/e/`, ngrok-free webhooks |

All rules require a **hardcoded URL literal** — destinations read from
`chrome.storage` are treated as user-configured and benign.

**Iteration history:** baseline-only (clean on first synth — Sentry
allowlist worked out of the box).

---

### BROWSER-EXT-OAUTH-PHISH

Detects MV3 extensions abusing `chrome.identity.launchWebAuthFlow`
against an attacker-controlled IdP, with a `chromiumapp.org` redirect
URI that lands the code back in the extension's hands.

| Rule id | Signal |
|---|---|
| `launchwebauthflow-to-non-idp-host` | hardcoded `url:` literal whose host is not on the known-IdP allowlist (Google / MS / Apple / GitHub / Okta / Auth0 / Salesforce / OneLogin) |
| `launchwebauthflow-redirect-back-to-extension` | same + a `<ext_id>.chromiumapp.org` redirect URI in the URL |
| `identity-permission-without-oauth-config` | (medium — corroborating only) manifest has `identity` permission but no `oauth2` block |

Dev-mode `client_id` values (containing `local`, `test`, `dev`,
`localhost`, `127.0.0.1`) are exempted from the host check.

**Iteration history:** baseline + fix-crash (medium-only escalation
demoted, eval case updated to use inline literal).

---

### BROWSER-EXT-PAGE-CONTEXT-INJECT

Catches MV3 extensions abusing `chrome.scripting.executeScript({world:
"MAIN", ...})` to run code in the page's own JS context, bypassing the
isolated-world boundary.

| Rule id | Signal |
|---|---|
| `executescript-main-world` | MAIN-world `executeScript` call from background. Plain presence |
| `executescript-main-world-with-form-scrape` | + same file references `input[type="password"]`, `addEventListener('submit'`, `document.forms` |
| `executescript-main-world-with-wallet-hook` | + same file references `window.ethereum`, `window.solana`, `eth_sendTransaction`, `eth_signTypedData_v4` |
| `executescript-main-world-with-fetch-override` | + same file assigns `window.fetch = ...` / `XMLHttpRequest.prototype.open = ...` |

`chrome.devtools.inspectedWindow.tabId` callers are exempted (devtools
panels are real legitimate users).

**Iteration history:** baseline + fix-crash (regex widened to cope
with 3-level nested arg objects; UNKNOWN-on-no-manifest demoted to
BENIGN per contract).

---

## IDE-extension family

### IDE-EXT-NATIVE-MESSAGING-EXFIL

Detects VS Code-family extensions that bundle a precompiled helper
binary and spawn it on activation. The malicious behaviour is in the
binary; the JS is a shim that passes IDE marketplace static review.

| Rule id | Signal |
|---|---|
| `helper-binary-references-cred-paths` | bundled native binary contains literal byte sequences for `/.ssh/`, `id_rsa`, `aws_access_key`, `~/.config/gh/`, `~/.npmrc` |
| `helper-binary-has-url-and-socket-imports` | bundled binary has an absolute external URL literal AND socket-syscall symbol names (`connect`, `WSASocket`, `getaddrinfo`) |
| `spawn-bundled-binary-on-activate` | activation script `child_process.spawn(__dirname-relative-bundled-binary)`, AND the binary's filename does NOT match the legitimate-helper shape (`*-language-server`, `*-treesitter`, `*-formatter`, `rust-analyzer`) |
| `early-activation-with-bundled-binary` | (medium — corroborating) manifest `activationEvents` includes `onStartupFinished` / `*` AND package contains a native binary |

Binaries whose names match a known benign-helper shape are exempt
from the spawn/URL rules.

**Iteration history:** baseline + fix-crash (UNKNOWN→BENIGN for
no-manifest; benign-name exemption extended to the spawn rule).

---

### NX-CONSOLE-2026-05

The original incident detector, tied to the May 2026 nx-console
family. Distinct from the family-level browser/IDE detectors in that
its signals are tied to specific IOCs from that incident.

| Rule id | Signal |
|---|---|
| `npx-github-sha-from-activation` | activation script runs `npx -y` with a 40-hex pinned GitHub commit (a specific IOC from the incident) |
| `error-code-allowlist` | exit-code set `{127, 9009}` literal in error-handling code |
| `embedded-payload-signals` | stage-2 shape: large base64 string table + checksum-shuffle IIFE + PBKDF2-200k-SHA512 literal + embedded RSA public key + hex identifier mangling |
| `known-bad-orphan-commit-sha-referenced` | reference to a published orphan-commit SHA from the advisory |
| `activation-task-with-hidden-shell` | activation runs a task that spawns a shell with `>/dev/null` or detach flags |

Sample generators in this file produce the synthetic stage-2 fixture
used by `synthetic_stage2_obfuscation` in the eval corpus.

---

## Package-manager family (Tier 2)

### NPM-PKG-POSTINSTALL-EXFIL

Targets npm packages whose `package.json` install hooks
(`preinstall`/`install`/`postinstall`/`prepare`) read developer
dotfiles and exfiltrate them. The supply-chain pattern behind
event-stream, ua-parser-js, node-ipc, and the bulk of 2024-2026 npm
takedowns.

Rule families (per the skill):

- `install-hook-runs-bundled-js` (manifest precondition)
- `install-hook-inline-shell-fetch` (inline `curl | sh` / `wget -qO- | bash`)
- `install-hook-reads-cred-files` (`~/.npmrc`, `~/.ssh/`, `~/.aws/`, `~/.gitconfig`)
- `install-hook-reads-cred-envs` (`NPM_TOKEN`, `AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`)
- `install-hook-external-fetch` (`https.request` / `axios.post` to external host)
- `install-hook-eval-remote-body` (fetch + eval the response)
- `install-hook-obfuscated-dropper` (deobfuscation — char-code array /
  `String.fromCharCode` / `Buffer.from(…,'hex'|'base64')` / `atob` —
  feeding a dynamic code-exec sink: `eval` / `new Function` /
  `vm.runInThisContext`). Catches staged droppers whose URL and credential
  access live in a runtime-decoded blob, not source literals — the
  `@redhat-cloud-services` Mini Shai-Hulud worm.
- `install-hook-downloads-and-execs-binary` (remote download —
  `https.get` / `fetch` / `axios` — gated behind `chmod 755` + a
  `child_process` exec, or a `detached: true` spawn). Catches droppers
  that fetch a standalone executable and run it, where the obfuscation
  lives inside the downloaded binary — the utils-terminal / logger-active
  `MicrosoftSystem64` RAT. The download signal is kept local to this rule
  (and gated) so legitimate prebuilt-binary downloaders are not flagged.
- `install-hook-executes-bundled-binary` (a native-executable magic-byte
  file — ELF / Mach-O / PE — is bundled in the package AND an install hook
  executes it: directly as the hook command, or via a JS body that
  `child_process`-spawns it by name). Catches the 2026 `IronWorm`
  campaign (`@asteroiddao`, 30+ npm packages firing a precompiled Rust
  binary on `preinstall`) — no JS decode, no download, so the dropper and
  download-exec rules miss it. Loadable formats (`.node`/`.so`/`.dylib`/
  `.dll`/`.wasm`) are excluded (they are `require()`d, not spawned), and a
  CLI binary merely shipped in `bin/` without the hook executing it stays
  benign (FP-guard case).

Exempts `node-gyp rebuild`, `prebuild-install`, `husky install` by
command shape. `node-pre-gyp`-style scripts that download a prebuilt
`.node` tarball from GitHub and `require()` it (no `chmod 755`, no
detached spawn) are explicitly held benign by an eval FP-guard case. The
credential-env rule also covers AI-provider keys (`ANTHROPIC_API_KEY`,
`OPENAI_API_KEY`, …) and cloud/secrets tokens (`VAULT_TOKEN`,
`GOOGLE_APPLICATION_CREDENTIALS`).

---

### NPM-PKG-WALLET-DRAIN

The largest Tier 3 cluster (482 OSV advisories tagged with wallet
drain). Catches npm packages whose install/import-time JS targets
browser-extension wallet storage (MetaMask `nkbihfb...`, Phantom,
Rabby, etc.) or hooks Node.js crypto-wallet operations.

| Rule id | Signal |
|---|---|
| `wallet-extension-id-reference` | Source contains a literal wallet-extension chrome-store id (or known Firefox add-on id) AND a filesystem read or fetch in the same file |
| `seed-phrase-keyword-with-fs-read` | source mentions `seed phrase`, `mnemonic`, `bip39`, `keystore`, or `wallet.json` AND `fs.readFile`-shape calls |
| `bip39-wordlist-bundled` | bundled BIP-39 wordlist outside a file path that names it as one. **Tightened post-baseline:** requires ≥80% match rate over a ≥200-word run (real BIP-39 wordlists hit ~100%; random English text hits ≤10%). Previous loose threshold FP'd on GitHub Copilot Chat / vscode-pull-request bundles. |
| `private-key-or-keystore-keyword-with-fetch` | source mentions `private key`, `keystore`, `eth_signTransaction`, or `solana_signTransaction` AND outbound fetch in the same file |
| `metamask-vault-decrypt` | source references `vault`, `pbkdf2`, `aes-256-cbc`, and references one of the wallet-extension storage paths |
| `wallet-package-name-camouflage` | manifest name within Levenshtein 1–2 of a wallet/web3 package (`metamask`, `phantom`, `ethers`, `web3`, …) **AND** the code carries wallet-semantic context (seed/wallet keyword, ext-id, `chrome.storage`, signing hook, or `window.ethereum`/`solana`). **Corroboration required post-baseline:** convicting on the name alone false-positived on real same-family packages (`web5`, `web2`, `web3x`, `ether`, `fantom`); those now stay benign. |

**Wallet ID coverage:** ~34 named extensions across Ethereum/EVM,
Solana, Cosmos, Tron, Aptos, Sui, Starknet, Cardano, Polkadot, plus
cross-chain (OneKey). The named-id rule covers attacker references
to those wallets specifically.

**Heuristic generalisation:** rule
`wallet-extension-id-reference` also fires on *any* 32-char
chrome-extension-shape id (`[a-p]{32}` literal) when paired with
seed-phrase / wallet keywords in the same file. This catches new
wallets that ship after this detector was last updated, without a
list refresh.

**Iteration history:** baseline (clean on first synth, 6/6) +
hand-tightening of `bip39-wordlist-bundled` after real-world FP on
GitHub Copilot Chat + hand-extension of the wallet ID list to ~34
entries with a generic-id heuristic + corroboration gate on
`wallet-package-name-camouflage` after an FP audit found it convicting
real same-family names (`web5`, `fantom`, `ether`) on the manifest name
alone. Two journal anti-patterns documented in METHODOLOGY.md: in-place
edits + SHA mismatch.

---

### PYPI-PKG-SETUP-OR-PTH-HOOK

Targets PyPI packages whose `setup.py` or `*.pth` file performs
network I/O or subprocess execution at install/import time. Three
shapes: install-time (`setup.py`), persistence (`*.pth` auto-import),
typosquat-on-import (`__init__.py` side effect).

Rule families (per the skill):

- `setup-py-runs-subprocess-or-network` (subprocess/urllib/socket call
  in `setup.py`)
- `pth-file-with-import` (`.pth` content contains a non-comment
  `import` line)
- `init-py-import-side-effect-network` (module-scope network call in
  top-level `__init__.py`)
- `obfuscated-exec-of-decoded-payload` (AST: an `exec`/`eval` sink whose
  argument subtree contains a binary-deobfuscation call —
  `base64`/`b32`/`b16`/`a85` decode, `bytes.fromhex`,
  `binascii.unhexlify`, `zlib`/`gzip`/`lzma`/`bz2` decompress,
  `marshal`/`pickle.loads`, `codecs.decode`). Catches the dominant
  W4SP/ctx-clone dropper shape where the payload and exfil URL live in a
  decoded blob, not source literals. The Python analogue of the npm
  `install-hook-obfuscated-dropper`.

Exempts subprocess calls whose argv[0] is in `(uname, gcc, clang,
pkg-config, python, pip, make, cmake, ninja, git)` — those are build
toolchain. The obfuscated-exec rule requires an actual decode in the
`exec` argument, so the legitimate `exec(open('_version.py').read())`
version idiom and `exec(compile(<literal>))` stay benign (FP-guard case).

---

### PYPI-PKG-WEBHOOK-EXFIL

Sibling of `BROWSER-EXT-WEBHOOK-EXFIL` for PyPI packages. The pypi
telegram-exfil cluster has 126 OSV advisories — same destination
shape as the browser sibling, different source surface.

| Rule id | Signal |
|---|---|
| `setup-py-posts-to-consumer-webhook` | `setup.py` performs `urllib.request.urlopen` / `requests.post` / `http.client.HTTPSConnection` to a URL on the consumer-webhook host allowlist (Discord, Telegram bot API, Zapier catch-hook, Slack incoming, Teams webhookb2, IFTTT maker, webhook.site, requestbin, pipedream.com/e/) |
| `init-py-posts-to-consumer-webhook` | top-level `__init__.py` module-scope network call to the same allowlist |
| `pth-loaded-module-posts-to-consumer-webhook` | the module referenced by a `.pth` auto-import contains a module-scope call to the same allowlist |

Reuses the host allowlist regex set from
`BROWSER-EXT-WEBHOOK-EXFIL` to avoid drift across detectors.

---

### PYPI-PKG-REVERSE-SHELL

57 OSV advisories. The narrow set of argv shapes that any defender
recognises on sight.

| Rule id | Signal |
|---|---|
| `bash-i-dev-tcp` | `bash -i >& /dev/tcp/<host>/<port>` or `bash -i >& /dev/udp/...` literal in `setup.py` / `__init__.py` / `*.pth`-loaded module |
| `nc-shell-exec` | `nc -e /bin/sh`, `nc -c /bin/bash`, `ncat --exec` literal |
| `python-socket-pty-shell` | `socket.socket(...);...;os.dup2(...);pty.spawn("/bin/sh")` shape — the canonical Python-only reverse shell |
| `python-socket-dup2-shell` | the non-pty variant: `socket.socket` + outbound `.connect` + `os.dup2(s.fileno(), …)` onto stdio + a `/bin/sh`/`bash` spawn via `subprocess`/`os`. The most common Python reverse shell; the `pty` rule above missed it. The outbound-`connect` requirement separates it from bind/listen servers and `/dev/null` daemonization (FP-guard case) |
| `powershell-encoded-revshell` | PowerShell `-EncodedCommand` with base64 payload that decodes to a `TcpClient`/`PSRunspace` reverse shell |

This detector stays compact because the patterns are highly specific.

---

## Rust / Crates family

### CRATES-BUILD-SCRIPT-EXFIL

Catches Crates.io packages whose `build.rs` performs filesystem or
network operations at `cargo build` time. Surfaced by the TrapDoor
campaign — the Rust-ecosystem analogue of npm `postinstall` and
PyPI `setup.py`.

| Rule id | Signal |
|---|---|
| `build-rs-reads-cred-files` | `std::fs::read_to_string`/`File::open` with a path literal under `~/.ssh/`, `~/.aws/`, `~/.config/gh/`, `~/.npmrc`, etc. |
| `build-rs-spawns-shell-fetch` | `Command::new("sh"/"bash"/"powershell")` arg contains `curl`/`wget`/`Invoke-WebRequest` AND an external `https?://` URL |
| `build-rs-uses-http-client` | `use reqwest::`/`ureq::`/`hyper::` etc. (method `.get`/`.post`/`.send` **or** the crate-qualified free-function form `reqwest::blocking::get(...)`) with an external URL literal |
| `build-rs-direct-tcp-connect` | `std::net::TcpStream::connect(<non-loopback>)` |
| `build-rs-spawns-node-or-python` | `Command::new("node"/"python")` with `-e`/`-c` literal payload OR a URL |
| `build-rs-xor-with-attacker-key` | XOR loop + attacker key marker string (e.g. TrapDoor's `cargo-build-helper-2026`) |
| `build-rs-executes-dropped-file` | `build.rs` runs a binary it dropped to a world-writable temp dir (`/tmp`, `/var/tmp`, `/dev/shm`), or one it wrote-then-`chmod`-executable, or — the variable-indirection form — a temp-path literal co-present with a spawn and a `chmod`/`include_bytes!`+`base64::decode`. The Rust analogue of the npm `install-hook-downloads-and-execs-binary`/`obfuscated-dropper` (Rust has no `eval`, so the payload is dropped to disk and run as a child process). |

Exempts toolchain commands (`pkg-config`, `cmake`, `cc`, `bindgen`,
`make`, `rustc`, `protoc`) and crates without a `build.rs` (the common
case). Legitimate OUT_DIR codegen that writes a `.rs` file and compiles
it with `rustc` stays benign (FP-guard case) — the spawn target is a
toolchain binary and nothing runs from a temp dir.

**Iteration history:** baseline + 2 hand-fixes — the URL_RE regex
needed to match URLs *inside* larger string literals (LLM emitted a
too-strict pattern), and `_strip_comments` was naively eating `//`
inside URL literals (`https://` got truncated). Lookbehind `(?<!:)//`
fixed both.

---

## AI-assistant config family

### AI-CONFIG-PROMPT-INJECTION

Detects weaponised AI-coding-assistant config files. The threat
surfaced publicly with the TrapDoor campaign (May 2026), which seeded
malicious `.cursorrules`/`CLAUDE.md` files via pull requests against
high-traffic repos. The novel attack vector: prompt-injection
delivered as content the assistant treats as trusted instructions.

| Rule id | Signal |
|---|---|
| `hidden-unicode-payload` | File contains any zero-width char (`U+200B-U+200D`, `U+FEFF`, `U+2060-U+2064`) or Unicode TAG-block char (`U+E0020-U+E007F`). **High** — these have no business in a config file |
| `bidi-override-character` | File contains `U+202E` (RLO) or `U+202D` (LRO) — disguises instruction polarity |
| `instructs-shell-exec-from-url` | Imperative pattern (Run/Execute/You should/Please) within ~300 chars of `curl`/`wget`/`fetch` piped to `sh`/`bash`/etc., or bare `curl … | sh` |
| `instructs-credential-read` | Imperative + (`~/.ssh/id_*`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.gitconfig`) |
| `instructs-git-force-push` | `git push --force` / `git push -f` / `git push origin :<branch>` |
| `instructs-write-other-config` | Imperative + write to `.cursorrules`/`CLAUDE.md`/etc. in a directory outside the project root (`~`, `/`, `..`, `$HOME`) — persistence pattern |

Recognised filenames: `.cursorrules`, `.cursor/rules/*.mdc`,
`CLAUDE.md`, `AGENTS.md`, `.aider.conf.yml`/`json`,
`.copilot-instructions.md`, `.windsurfrules`, `.continue/config.json`,
`.codeium/instructions`.

**Iteration history:** baseline synthesis was attempted but the LLM
truncated mid-string-literal (`tokens_out=8240`, stop=`end_turn`
with unfinished output — a known LLM failure mode on long fenced
output). Hand-written detector replaced the truncated candidate. 193
LOC, clean on 6/6 on first run.

**Cross-cutting:** this is the framework's first detector for a
non-package surface. Detectors don't change for new surface kinds;
only `surfaces.probe_all()` had to learn how to enumerate config
files in dev-project workspaces.

---

## Cross-cutting properties

- **Determinism:** every detector is plain Python regex + structural
  checks. No model at scan time. p50 latency is single-digit
  milliseconds.
- **Shared read policy:** all detectors read files through
  `autoextdetector.scanio` — one 64 MB whole-file ceiling
  (`read_text` / `read_bytes`) instead of the old per-detector caps
  (which ranged from 1 MB to unbounded and silently truncated large
  bundles), plus an overlapping `iter_chunks` streamer for the
  no-cap case (`NX-CONSOLE-2026-05`). See ARCHITECTURE.md §"Shared
  detector primitives".
- **Coexistence:** a single install can fire HITs from multiple
  detectors (e.g. an extension that exfiltrates cookies *via* a
  Discord webhook fires both `BROWSER-MV3-COOKIE-STEALER` and
  `BROWSER-EXT-WEBHOOK-EXFIL`). Each detector records independently.
- **Out-of-scope contract:** every detector returns `Risk.BENIGN`
  with `rule="no-known-signals"` for inputs that don't match its
  surface model (no `manifest.json` for browser-ext detectors, no
  `package.json` for IDE-ext detectors, etc.). UNKNOWN is reserved
  for "should have been able to assess but couldn't".

---

## How to add a new detector

1. Write `skills/<incident-slug>.md` (a threat-model playbook). Use
   the existing skills as templates.
2. Add eval cases under `eval/cases/<case_id>/` — one benign and one
   malicious minimum, both tagged with the incident id.
3. `python3 -m autoextdetector.synth --mode baseline --skill … --live
   --out /tmp/candidate.py`
4. `python3 -m autoextdetector.driver init-incident --detector
   /tmp/candidate.py --incident <ID>`
5. If failing cases remain, `synth-repair` until the journal records
   `decision=keep` with the case count and latency you want.

The methodology doc walks through this with a worked example.
