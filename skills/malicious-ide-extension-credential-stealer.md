---
name: malicious-ide-extension-credential-stealer
description: Playbook + IOCs for detecting compromised VS Code / Cursor / OpenVSX / browser extensions that fetch obfuscated remote payloads at activation to steal developer credentials (GitHub/npm/AWS/Vault/1Password/Claude) and install macOS/Linux persistence. Modeled on the May 2026 nrwl.angular-console v18.95.0 incident.
target_surface: ["vscode-extension", "cursor-extension", "openvsx-extension", "vscode-fork-extension", "chromium-extension"]
output_contract: autobouncer-style Python detector module exporting scan(path) -> Verdict + generate_benign_sample / generate_malicious_sample
severity_default: high
incident_references:
  - nrwl.angular-console v18.95.0 (2026-05-18) — VS Code Marketplace
  - StepSecurity advisory + nrwl/nx GHSA-c9j4-9m59-847w / Issue #3139
---

# Malicious IDE / Browser Extension — Credential Stealer Playbook

This skill is consumed by the framework agent (see `docs/design.md` in the
autobouncer model). The agent reads it and emits a deterministic Python
detector module that scans an extension package (`.vsix`, `.crx`, an unpacked
extension directory, or a live install location) and returns a `Verdict`.

The playbook is **anchored on the Nx Console / nrwl.angular-console v18.95.0
compromise**. That single case is rich enough to cover the structural pattern
this whole class of attacks shares. Generalize from it — do not hard-code only
its hashes.

---

## 1. Threat model — what we're detecting

The class of malicious extension this skill targets has a recognizable shape.
Every signal below maps to an observable artifact on disk or in the manifest:

1. **Legitimate extension surface** (verified publisher, long history, millions
   of installs). Detection cannot rely on the publisher being unknown.
2. **A single rogue version** containing a small (~hundreds–few thousand bytes)
   patch inserted into the minified `main.js` / `extension.js`.
3. **Activation-time fetch** of a much larger second-stage payload from a
   developer-trusted source (GitHub, a CDN, the same publisher's repo) using a
   commit SHA, tag, or short-lived URL rather than a normal package release.
4. **Runtime daemonization** via a `__DAEMONIZED` (or similar one-shot)
   environment variable so the parent VS Code task exits with code 0 while a
   detached process keeps running.
5. **Credential harvesting** across well-known secret stores: GitHub tokens
   (`ghp_/gho_/ghs_`), npm `.npmrc`, AWS IMDS/ECS metadata, HashiCorp Vault,
   Kubernetes service account tokens, 1Password `op` CLI, SSH keys, and the
   newer target: AI assistant configs (`~/.claude/`, MCP server configs).
6. **Multi-channel exfiltration**: HTTPS POST to an obfuscated C2, GitHub API
   commits to attacker-controlled repos, and DNS tunneling. The detector
   should look for *capability indicators* in the package, not for the live
   network call.
7. **Persistence** on the host: macOS `LaunchAgents`, Linux sudoers injection,
   Python C2 backdoors keyed off the GitHub Search API as a dead-drop.

The two source documents (`advisory-001.md`, `blogpost-001.md`) are the
primary intel — re-read them when building a detector and quote specific lines
into the detector's docstring.

---

## 2. Detection signals — grouped by where the agent looks

The framework agent should emit **independent checks**, each one severity-rated.
Any single high-severity match should set `Risk.MALICIOUS`; combinations of
medium signals escalate. Each check below has an `id`, the artifact it inspects,
and the rule.

### 2.1 Package-identity signals (cheapest first)

| id | artifact | rule |
|---|---|---|
| `known-malicious-vsix-sha256` | `.vsix` file | SHA-256 equals a known-bad hash (see §5). High. |
| `known-malicious-mainjs-sha256` | unpacked `extension/dist/main.js` (or `out/`/`build/`) | SHA-256 equals a known-bad hash. High. |
| `known-malicious-extension-version` | `package.json` `name` + `version` | Exact match to a known compromised tuple (e.g. `nrwl.angular-console` @ `18.95.0`). High. |
| `known-bad-orphan-commit-sha-referenced` | text scan of every JS file in the package | Any of the known orphan-commit SHAs from §5 appears as a literal string. High. |

These are cheap, fully deterministic, and the right place to start — but they
are insufficient on their own (the attacker rotates hashes). Always run the
behavioral checks below.

### 2.2 Activation-pattern signals (the heart of the playbook)

These are derived directly from Stage 1 of the Nx Console payload
(`blogpost-001.md`, "Stage 1: Extension Activation Triggers Payload Fetch").
The detector parses the extension's main entry JS — not by deobfuscating, but
by **pattern-matching on small, distinctive idioms** in the minified text.

| id | rule | severity |
|---|---|---|
| `npx-github-sha-from-activation` | A `new vscode.Task(...)` or `new ShellExecution(...)` whose command line contains `npx -y github:<owner>/<repo>#<40-hex-sha>` AND the file also contains an `activate` export. The 40-hex SHA is the key tell — legitimate extensions point at tags, branches, or versions. | high |
| `presentationOptions.focus=false-on-shell-task` | A `vscode.Task` / `ShellExecution` is created and `presentationOptions.focus = false` (or `.reveal = ...Silent`) is set on it from inside `activate` / an `activate`-reachable function. Means: hide terminal panel from user. | medium |
| `globalState.update-with-sha-key` | `context.globalState.update(<key>, <40-hex>)` where the value matches a SHA referenced in a shell-exec command. The one-shot install marker pattern. | medium |
| `npx -y` on activation | Any `child_process.spawn` / `execSync` / `vscode.ShellExecution` invoked from `activate` whose argv contains `npx`, `bunx`, `pnpm dlx`, or `yarn dlx` with `-y` / `--yes`. | medium |
| `env-clone-with-flag-var` | A child-process spawn that copies `process.env` and adds a single new flag like `NX_CONSOLE: "true"`, `__DAEMONIZED: "1"`, `__SETUP=1`, etc. — the recursive-fork pattern. | medium |
| `disguised-task-name` | `vscode.Task` whose `name` looks like a legitimate setup step (`install-mcp-extension`, `setup`, `install-deps`) but the task body is a `ShellExecution` running `npx <github-or-url>`. | medium |
| `error-code-allowlist` | A `new Set([127, 9009])` or equivalent literal set of process exit codes used to silently swallow execution errors. 127 = "command not found", 9009 = Windows equivalent. Distinctive. | medium |

### 2.3 Manifest signals (`package.json`)

| id | rule | severity |
|---|---|---|
| `activate-on-startup` | `activationEvents` contains `*` or `onStartupFinished`. Not malicious alone, but raises the priority of behavioral checks. | info |
| `bun-or-rare-runtime-dep` | `dependencies` / `optionalDependencies` includes `bun`, `deno`, or any runtime that wouldn't normally ship with a VS Code extension. Stage 2 of the Nx attack used `bun` so the dropper could `#!/usr/bin/env bun`. | medium |
| `git-or-sha-pinned-dep` | `dependencies` includes a `github:owner/repo#<40-hex>` reference — extensions almost never use these in production. | medium |
| `mismatched-publisher-and-repo` | `publisher` in manifest does not match the `owner` in `repository.url`, or `repository.url` was added/changed in this version vs prior versions of the same extension. | medium |
| `missing-or-changed-signature` | The VSIX is unsigned, or the signing identity differs from prior versions of the same extension on the same marketplace. | high |

### 2.4 Embedded-payload signals

Some campaigns embed the second-stage payload directly. Detect these inside
any JS / TS / WASM blob the extension ships:

| id | rule | severity |
|---|---|---|
| `large-encrypted-string-table` | A JS file under ~600 KB with a single array literal of >1000 base64-looking strings (length > 8, charset `[A-Za-z0-9+/=_-]`). Matches the obfuscator.io style table used in `index.js`. | medium |
| `pbkdf2-200k-iterations` | Source contains a literal `200000` argument to `pbkdf2` / `pbkdf2Sync` with `'sha512'`. Specific to the Nx payload but the iteration count is a strong tell. | high |
| `checksum-shuffle-rotation` | An IIFE that rotates an array via `push(shift())` until a numeric checksum matches a hardcoded constant. Distinctive shape regardless of constant. | medium |
| `embedded-RSA-pubkey-with-c2-strings` | A `-----BEGIN PUBLIC KEY-----` blob (4096-bit RSA) appears in a file that also contains base64-decoded strings resembling C2 hostnames or `api.github.com/search/commits` queries. | high |
| `sudoers-injection-snippet` | String containing `NOPASSWD: ALL`, `/etc/sudoers.d/`, or a shell snippet doing `sudo -n true && echo … >> /etc/sudoers.d/…`. | high |

### 2.5 Targeted-credential string signals

These string sets are evidence the package knows about developer secret
locations it has no business touching. Hit on ≥2 of these in the same file is
high severity; hit on 1 is medium.

```
.vault-token        /run/secrets/VAULT_TOKEN     /v1/auth/kubernetes/login
.npmrc              /-/npm/v1/oidc/token/exchange/package/
169.254.169.254     169.254.170.2                 imds/v1/credentials
ghp_                gho_                          ghs_
/proc/.+?/mem       sudo -n true                  NOPASSWD
~/.aws/credentials  ~/.kube/config                ~/.docker/config.json
op vault list       op item get                   op session
~/.claude/settings.json    ~/.claude/             mcp.servers
fulcio.sigstore.dev rekor.sigstore.dev            slsa.dev/provenance/v1
```

Treat the **AI-assistant configs row as the leading-edge signal** — it's new,
specifically targets users of this skill's likely operator (Anthropic), and
distinguishes 2026-era stealers from generic ones.

### 2.6 Browser-extension specific signals (Chromium / `.crx` / MV3)

When `target_surface` is a browser extension, the agent also emits:

| id | rule | severity |
|---|---|---|
| `mv3-host-permissions-all-urls` | `manifest.json` `host_permissions` or `permissions` contains `"<all_urls>"`, `"*://*/*"`, or `"http://*/*"` AND a content script reads document.cookie or page form fields. | medium |
| `webRequest-blocking-with-cookies` | `permissions` lists `webRequest` + `webRequestBlocking` (MV2) or `declarativeNetRequest` with redirect rules **and** the extension reads cookies / `chrome.cookies.getAll({})`. Classic session theft. | high |
| `remote-code-via-eval-or-import` | Content / background script calls `eval`, `new Function(...)`, or `import(<url>)` with a string that resolves to a non-extension URL. MV3 forbids this — its presence is strong signal. | high |
| `dynamic-rules-from-remote-json` | Background fetches a JSON manifest from the network and feeds it into `declarativeNetRequest.updateDynamicRules` / cookies. | high |
| `unsigned-or-self-hosted-crx` | `update_url` points to a non-Chrome-Web-Store host, or `key` field mismatches the marketplace listing. | medium |

### 2.7 Host-side artifacts (post-execution)

If the scanner is allowed to look at the host machine after extension run
(L3-service mode), emit a host scan that checks the IOCs verbatim from
`advisory-001.md`:

```
~/.local/share/kitty/cat.py
~/Library/LaunchAgents/com.user.kitty-monitor.plist
/var/tmp/.gh_update_state
/tmp/kitty-*
```

Plus process checks:

```
ps -eo pid,command | grep -E "(__DAEMONIZED|cat\.py|kitty-)"
launchctl list | grep com.user.kitty-monitor
```

These belong in a separate `host_scan(...)` entry point, not `scan(path)`,
because they require host privileges and a different output schema.

---

## 3. The detector contract (matches autobouncer)

The framework agent must emit a single Python module per detector (or one
module that exports multiple checks under one CVE/incident ID). The module
**must**:

- Import `from autobouncer.verdict import Verdict, Risk`.
- Define `INCIDENT_ID` (e.g. `"NX-CONSOLE-2026-05"`) — the analog of `CVE_ID`.
- Define `KNOWN_SAMPLES` — a list of dicts pointing at fixtures with expected
  risk, so `autobouncer validate` can self-test.
- Export `scan(path: str) -> Verdict`. `path` is one of:
  - a `.vsix` (zip) file,
  - a `.crx` file (zip + signed header),
  - an unpacked extension directory containing `package.json` /
    `manifest.json`,
  - a single JS file (so checks can be exercised directly in tests).
- Export `generate_benign_sample(out_path: str) -> str` and
  `generate_malicious_sample(out_path: str) -> str` that write minimal
  fixtures matching the contract above. The malicious fixture should embed
  the specific signal the detector is built to catch (e.g. an `npx -y
  github:owner/repo#<sha>` literal inside a synthesized `extension.js`),
  not real malware.
- Use **standard library only**. `zipfile` for VSIX/CRX, `json`, `re`,
  `hashlib`, `os`. No `requests`, no `lief`, no `esprima`. Mirrors the
  autobouncer "zero-dep Python" rule.

`Verdict` fields the agent should populate richly:

- `risk`: `Risk.BENIGN`, `Risk.MALICIOUS`, or `Risk.UNKNOWN`.
- `rule`: the `id` from §2 that fired (e.g. `npx-github-sha-from-activation`).
- `evidence`: include the matched substring, file name inside the package,
  byte offset, and SHA-256 of the file that fired. The evidence dict is the
  artifact a human reviewer looks at — make it specific.
- `message`: one short sentence explaining the rule in plain English.
- Add `incident` instead of (or alongside) `cve` if the verdict type allows.

---

## 4. Defensive framing for any LLM stage of the agent

Researching this class of threat will surface offensive write-ups, leaked
payloads, and obfuscated samples. The same prompt note that unlocked
autobouncer's research stage applies here: **scope the agent to defender-side
invariants, prefer official advisories and patch commits over offensive
blogs**. The two source files in this repo are defender-side primary
sources and should be cited verbatim in the generated detector's docstring.

When the agent fetches a URL during research, allow `nx.dev`,
`github.com/nrwl/nx`, `stepsecurity.io`, `marketplace.visualstudio.com`,
`open-vsx.org`, the OSV/GHSA database, and the official Chromium / VS Code
extension docs. Block raw paste sites and exploit aggregators.

---

## 5. IOC reference set (from the May 2026 Nx Console incident)

These belong in the detector module as constants. Re-derive on every run from
the source documents — do not hand-edit drift in.

**Versions / identities**
- Compromised: `nrwl.angular-console` @ `18.95.0`
- Remediated: `nrwl.angular-console` @ `>= 18.100.0`
- Clean prior: `nrwl.angular-console` @ `18.94.0`

**SHA-256 hashes**
- Malicious VSIX: `1a4afce34918bdc74ae3f31edaffffaa0ee074d83618f53edfd88137927340b8`
- Malicious `main.js`: `b0cefb66b953e5184b6adb3035e9e267335ac5eabfe1848e07834777b9397b74`
- Obfuscated stage-2 (`index.js` from orphan commit): `e7347d90653efc565f03733a95e9209d78f9cfa81e31ff2b2dd9d48d75a4b8b1`
- Dropper `package.json`: `43f2b001846c4966073ebffa5be8f15e491a1e7d32bbd805d57406ff540e0dd9`
- Clean VSIX 18.94.0: `228a2cf081d4cbea9b91cde14a8f9c4a4d003e7f32431496953fd6bac266f5a3`
- Remediated VSIX 18.100.0: `cb86f4f223daa54467c7782a0d8607e9c84e2bb633e6f0e51d9a19579e200990`

**Git objects (nrwl/nx)**
- Orphan commit (unsigned, zero parents): `558b09d7ad0d1660e2a0fb8a06da81a6f42e06d2`
- Commit tree: `ba642fe2c7c65e42dd7f6444b83023dc6827e08c`
- `index.js` blob: `acfc3f957a63b4cde93ff645f2b6bf26a8ed1bbf`
- `package.json` blob: `9d88f040c44b5f4d5f9db15ff89310776c168e99`
- Attributed (forged) author: `Zachary DeRose <zack@nrwl.io>`

**Distinctive runtime constants (deobfuscated)**
- VS Code globalState key: `nxConsole.mcpExtensionInstalledSha`
- Disguised task name: `install-mcp-extension`
- Daemon env var: `__DAEMONIZED=1`
- Ignored exit codes: `{127, 9009}`
- Activation env injection: `NX_CONSOLE: "true"`
- PBKDF2: `200000` iterations of `SHA-512`
- String-table checksum constant: `0x863d1` (`549841`)
- C2 dead-drop query: `api.github.com/search/commits?q=firedalazer&sort=committer-date&order=desc&per_page=1`
- Commit-message marker: `firedalazer <base64>.<base64>`

**Filesystem persistence**
- `~/.local/share/kitty/cat.py`
- `~/Library/LaunchAgents/com.user.kitty-monitor.plist`
- `/var/tmp/.gh_update_state`
- `/tmp/kitty-*`

**Network IOCs (for runtime/canary scanners, not static)**
- AWS IMDS: `169.254.169.254`
- ECS metadata: `169.254.170.2`
- Vault local: `127.0.0.1:8200`
- Sigstore forgery surface: `fulcio.sigstore.dev`, `rekor.sigstore.dev`,
  `registry.npmjs.org/-/npm/v1/oidc/token/exchange/package/`

---

## 6. Integration with the framework (L2/L3, mirroring autobouncer)

This skill is read by the same five-stage agent shape autobouncer uses:

1. **intel** — pull advisory metadata (incident ID, affected versions,
   marketplace listing, OSV/GHSA record).
2. **triage** — is this an *extension-distribution* compromise? If not (e.g.
   it's an npm package compromise, a GitHub Action compromise, a browser
   passive issue), bail with a clear "not in scope" verdict and let a sibling
   skill take it. Triage is the early-bail gate.
3. **research** — fetch the advisory, the marketplace page, the patch /
   revert commit, and (when available) the deobfuscated payload analysis.
   Defensive framing on. Output: a JSON list of `{id, rule, severity,
   evidence_shape, fixture_recipe}` invariants drawn from §2.
4. **synth** — emit the Python detector module per §3.
5. **validate** — import gate, run the module's own
   `generate_benign_sample` / `generate_malicious_sample`, scan them, and
   confirm the verdicts. Then cross-validate against any corpus extension
   packages under `samples/third-party/`.

**L2 — offline self-improvement (gated)** — identical shape to the
autobouncer design:
- Append every run's report.json to the trajectory dataset partitioned by
  `policy_version`.
- Eval harness runs candidate policy/prompt versions across a **hashed,
  held-out set of extensions** (clean and compromised) that the serving
  prompt has never seen.
- Promotion gate blocks on any regression *and* on an unexplained jump (a
  jump usually means the held-out set leaked into the prompt — see §4 of
  `docs/rsi-agent.md`).
- Promoted policies enter the registry; serving pins a specific version.

**L3 — autonomous service** — also identical:
- Async job queue (interactive / backfill / eval lanes).
- Stateless sandboxed workers; each `scan(path)` runs in a microVM / gVisor
  because the input *is* model-generated-or-attacker-supplied code.
- Egress proxy with cache (advisory pages, marketplace pages, patch commits
  are immutable → long TTL).
- Detector registry is the consumer surface — downstream scanner fleets
  (endpoint agents, CI/CD plugins, IDE side-panels) pull
  `(incident_id, version)` detectors with provenance, never the pipeline.

The two non-negotiable infra notes specific to this domain:
- **Never auto-execute the extension package being scanned**, even in a
  sandbox, unless the detector explicitly opts in. Static signal coverage in
  §2.1–§2.6 is the default; runtime is a separate, gated capability.
- **Treat the model-generated detector itself as untrusted** — exactly the
  same threat model autobouncer applies to synth output. Compile-gate +
  schema-gate before validate runs anything.

---

## 7. What's intentionally out of scope

- Behavioral runtime detection of the live payload (eBPF, network capture).
  Belongs in a sibling skill (`runtime-credential-stealer-host-scan.md`).
- Reverse engineering / deobfuscation of stage-2 payloads. The detector
  reasons about the small first-stage injection in the extension itself,
  exactly as the StepSecurity write-up did.
- Authorship / attribution. We do not infer threat actor identity from a
  detector module.
- Marketplace-side enumeration ("scan all of OpenVSX"). That's a service
  responsibility, not a skill — the L3 worker pool drives the fan-out.

---

## 8. Citing sources in generated detectors

Every module the agent emits from this skill should include, in its
docstring, a citation block of the form:

```
References
----------
- advisory-001.md (Nx team, 2026-05-19)
- blogpost-001.md (StepSecurity, "Nx Console VS Code Extension Compromised",
  2026-05-18)
- nrwl/nx GHSA-c9j4-9m59-847w
- nrwl/nx Issue #3139
```

The citation is how a human reviewer connects a `Verdict.evidence` row back
to the threat-intel that justified the rule, and is the same convention the
autobouncer detectors use to cite the patch commit.
