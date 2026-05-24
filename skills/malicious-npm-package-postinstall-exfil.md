---
name: malicious-npm-package-postinstall-exfil
description: Playbook + IOCs for malicious npm packages that abuse package.json install hooks (preinstall / install / postinstall / prepare) to read developer dotfiles (.npmrc, .ssh, .aws/credentials, .gitconfig, ~/.config/gh/) and exfiltrate them to a hardcoded external host. The dominant pattern behind event-stream, ua-parser-js, node-ipc, and dozens of subsequent npm supply-chain compromises.
target_surface: ["npm-global", "npm-cwd"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - GHSA-mh6f-8j2x-4483 (ua-parser-js cryptominer)
  - GHSA-gjf6-2hjp-2g79 (node-ipc protestware)
  - npm advisory: event-stream / flatmap-stream
  - many 2024-2026 typosquatting incidents
---

# Malicious npm Package — Postinstall-Exfil Playbook

npm package install hooks (`preinstall`, `install`, `postinstall`,
`prepare`) are run by the package manager every time the package is
installed — including by tooling that recursively installs a project's
deps. They have full filesystem and network access in the user's
context. That's the most common channel through which supply-chain
attacks deploy.

The detector reads the *installed package's* `package.json` plus any
hook scripts referenced from it.

---

## 1. Threat model

A canonical malicious postinstall package has these properties:

1. **`package.json` declares an install hook** under `scripts`
   (`preinstall`, `install`, `postinstall`, or `prepare`) that
   references a JS file in the package, or runs an inline command.
2. **The referenced hook script (or inline command) performs
   filesystem reads of credential paths**: `~/.npmrc`, `~/.ssh/`,
   `~/.aws/credentials`, `~/.gitconfig`, `~/.config/gh/`,
   environment variables like `process.env.NPM_TOKEN`,
   `process.env.AWS_ACCESS_KEY_ID`, `process.env.GITHUB_TOKEN`,
   `process.env.GH_TOKEN`.
3. **The hook also performs network I/O to a hardcoded external
   host**: a `require('http').request`, `require('https').request`,
   `fetch(`, `axios.post`, or an inline `curl -sS https://... | bash`
   / `wget -qO- ... | sh`.
4. **The destination host is hardcoded** — string literal in the
   script, not constructed from `process.env.<...>` (a CI dest URL is
   usually env-driven and benign).

---

## 2. Detection signals

### 2.1 Manifest-identity signals

| id | rule | severity |
|---|---|---|
| `install-hook-runs-bundled-js` | `package.json.scripts` contains one of `preinstall`/`install`/`postinstall`/`prepare` whose value is a `node <script.js>` invocation (or just a `<script.js>` filename) referring to a file inside the package. Necessary precondition. | medium |
| `install-hook-inline-shell-fetch` | `package.json.scripts` install hook is an inline shell command containing `curl` or `wget` with `https?://` + a pipe to a shell (`|sh`, `|bash`) or a `>>` to a file in `$HOME`. | high |

### 2.2 Script-behavior signals (applied to the hook script's JS source)

| id | rule | severity |
|---|---|---|
| `install-hook-reads-cred-files` | The hook script source contains `fs.readFile`/`fs.readFileSync`/`fs.createReadStream` with a path literal matching `~/.npmrc`, `~/.ssh/`, `~/.aws/`, `~/.gitconfig`, `~/.config/gh/`, `/etc/passwd`. | high |
| `install-hook-reads-cred-envs` | The hook script source references `process.env.NPM_TOKEN`, `process.env.AWS_ACCESS_KEY_ID`, `process.env.AWS_SECRET_ACCESS_KEY`, `process.env.GITHUB_TOKEN`, `process.env.GH_TOKEN`. | high |
| `install-hook-external-fetch` | The hook script source contains `https.request`/`http.request`/`fetch(`/`axios.post(` with a hardcoded external URL literal. | high |
| `install-hook-eval-remote-body` | The hook script source fetches a URL AND passes the response to `eval(`, `new Function(`, `vm.runInThisContext`, or `child_process.exec`. | high |

### 2.3 Argument-level discrimination

- A hook that only runs `node-gyp rebuild`, `prebuild-install`, or
  `husky install` is benign — exempt by command shape.
- A hook that reads `process.env.HOME` or `process.env.PATH` is not
  by itself credential exfil. Only the specific credential-env names
  above qualify.
- An inline hook that only `echo`s, `mkdir`s, or runs platform-detect
  commands (`node -e "console.log(process.platform)"`) is benign.

---

## 3. Detector contract

Standard. `INCIDENT_ID = "NPM-PKG-POSTINSTALL-EXFIL"`.

The input is the installed package directory — i.e. one
`node_modules/<pkg>/` subtree. Read its `package.json`, then if a hook
is declared, read the referenced JS file from the same package.

If the input is not a npm package directory (no `package.json` with
`name` + `version`), return `BENIGN no-known-signals`.

---

## 4. Out of scope

- Native postinstall builds via `node-gyp`. Their job is to compile C
  code, not exfiltrate. Exempted by command-shape check.
- `husky` install hooks. They wire up git hooks locally — no network.
- Packages that legitimately request credentials at runtime
  (`npm login`, `aws-sdk`, `gh`). Those are entry-point CLIs, not
  install hooks.
- Typosquatting detection itself (deciding whether a package's *name*
  is a typo of a popular one). That's a curation problem, not a
  static-analysis problem. Bumblebee + an advisory feed is the right
  tool.
