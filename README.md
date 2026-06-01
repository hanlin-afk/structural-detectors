# autoextdetector

A loop-driven framework for building static, structural detectors against
supply-chain attacks on developer endpoints. Plain Python regex at scan
time, an LLM only at synth time, a held-out eval corpus enforcing
keep/discard decisions, every attempt journaled.

Today: **14 detectors** covering browser extensions, IDE extensions,
npm + PyPI + Crates packages, and AI-assistant config files. **~62
fireable rules.** **52 surfaces probed** on macOS in ~10 seconds end
to end.

---

## Why this exists

Two decades of EDR/XDR investment hasn't moved the needle on supply-chain
attacks because the malicious behaviour happens inside *legitimate*
execution context — `node` runs `node install.js`, `python` runs
`setup.py`, the package manager has every right to read the home
directory, the destination is `discord.com` which the user already
talks to all day.

The detection layer that catches a malicious `postinstall` hook reading
`~/.aws/credentials` doesn't exist in most companies. This framework
ships it: regex over a few hundred KB of package source, plus the
operating-model to keep the rule set honest as attacks evolve.

For the empirical evidence that supply-chain attacks cluster into a
handful of recurring shapes (rather than each being a unique 0-day),
see *Supply-Chain Attacks Cluster: 230,000 Advisories, Five Patterns*
on msuiche.com.

---

## Quick start

Requires Python 3.10+. Zero non-stdlib dependencies at scan time.

```sh
git clone https://github.com/msuiche/autoextdetector
cd autoextdetector

# Inventory every surface this tool knows how to enumerate on your machine.
PYTHONPATH=src python3 -m autoextdetector list-surfaces

# Scan everything. Default mode is the live TUI; --plain for grep-friendly output.
PYTHONPATH=src python3 -m autoextdetector scan-host --detectors-dir detectors
```

A clean run reports `status=clean / hits=0`. A flagged install gets
emitted as one `HIT` block per detector that fires, with the rule id,
the evidence file, and ±140 chars of code context around the match.

```
HIT  NPM-PKG-POSTINSTALL-EXFIL  install-hook-reads-cred-files
     surface=npm-global ext=color-utils-extended v=1.0.4
     /opt/homebrew/lib/node_modules/color-utils-extended
     evidence: file=scripts/install-hook.js
     match:    "fs.readFileSync" at scripts/install-hook.js:8 (3 occurrences)
     context:  ...path.join(home, ".npmrc")), aws_creds: safeRead(path.join...
```

---

## What it covers

14 detectors across the surfaces a 2026-era developer machine actually
has open to package-supply-chain attackers:

| Detector | Surface | Threat class |
|---|---|---|
| `NPM-PKG-POSTINSTALL-EXFIL` | npm-global / pnpm / yarn | install-hook reads dotfiles → external POST |
| `NPM-PKG-WALLET-DRAIN` | npm | crypto-wallet extension storage scraping + seed-phrase fs reads |
| `PYPI-PKG-SETUP-OR-PTH-HOOK` | site-packages | `setup.py` / `.pth` auto-import / `__init__.py` module-scope network |
| `PYPI-PKG-WEBHOOK-EXFIL` | site-packages | POST to Discord / Telegram / Zapier / Slack hooks |
| `PYPI-PKG-REVERSE-SHELL` | site-packages | `bash -i /dev/tcp` / `nc -e` / Python socket+pty |
| `CRATES-BUILD-SCRIPT-EXFIL` | `~/.cargo/registry/src/` | `build.rs` cred-file reads, curl-pipe-sh, HTTP-crate calls |
| `BROWSER-MV3-COOKIE-STEALER` | Chromium + Safari WebExt + Firefox | `chrome.cookies.getAll` + outbound + manifest preconditions |
| `BROWSER-LOCAL-DATA-EXFIL` | Chromium + Safari + Firefox | history / bookmarks / downloads / tabs / topSites + outbound |
| `BROWSER-EXT-WEBHOOK-EXFIL` | Chromium + Safari + Firefox | Discord / Telegram / Zapier / Slack / IFTTT destinations |
| `BROWSER-EXT-OAUTH-PHISH` | Chromium + Safari | `launchWebAuthFlow` against non-IdP host + chromiumapp.org redirect |
| `BROWSER-EXT-PAGE-CONTEXT-INJECT` | Chromium + Safari | `executeScript({world: "MAIN"})` with wallet hooks / form scraping |
| `IDE-EXT-NATIVE-MESSAGING-EXFIL` | VS Code-family | bundled native helper binary with external URLs + socket symbols |
| `NX-CONSOLE-2026-05` | VS Code-family | the May 2026 nx-console family (specific IOCs) |
| `AI-CONFIG-PROMPT-INJECTION` | `~/Projects/`, `~/code/`, etc. | hidden-Unicode payloads + imperative shell/cred-read instructions in `.cursorrules`/`CLAUDE.md`/`AGENTS.md` |

Per-detector rule tables and iteration history: `DETECTORS.md`.
Per-surface enumeration paths: `ECOSYSTEMS.md`.

---

## How a detector gets built

Each detector starts as a **skill** — a markdown playbook in `skills/`
that describes the threat class, lists the signals to detect, and
declares the detector contract. An LLM synth step produces the
candidate Python module, which a sandboxed validator runs against a
held-out eval corpus. The Pareto decide gate keeps attempts that
strictly improve and rejects the rest. Every attempt is journaled in
`detectors/<INCIDENT_ID>/journal.jsonl` whether kept or discarded.

```
   skill            eval/                     surfaces.py
(human-written)  (host-owned cases)         (where to look)
       │                │                          │
       ▼                ▼                          ▼
   synth ──► LLM ──► .py file  validate ──► journal.jsonl
   (one-shot)         (regex     (subprocess         (audit)
                       detector)   sandbox)            │
                                       │              keep / discard
                                       │            (Pareto decide)
                                       ▼
                              detectors/<INCIDENT>/current.py
                                       │
                                       ▼
                                  scan-host ◄── ~/.{vscode,cargo,…}
```

The LLM writes detectors *offline*. **Nothing learned runs at scan
time.** Once a detector is journaled, it's static Python that imports
`autoextdetector.verdict` and the standard library — no network, no
model dependency, no runtime telemetry.

Full pipeline walkthrough: `METHODOLOGY.md`.
Compact architecture overview: `ARCHITECTURE.md`.

---

## Threat-class coverage strategy

The 14 detectors map cleanly onto five recurring behavioural patterns
identified by clustering 230,000+ OSV/GHSA malicious-package
advisories:

1. **install-hook exfil** — npm postinstall / PyPI `setup.py` /
   Crates `build.rs` reading dotfiles, POSTing externally.
2. **wallet drain** — filesystem walks for known wallet-extension
   storage IDs, seed-phrase keyword + fs-read proximity.
3. **webhook destination** — POST to a consumer-grade webhook
   service (Discord / Telegram / Zapier / Slack / IFTTT /
   webhook.site). One host allowlist covers the cluster across every
   ecosystem.
4. **import-time / startup network** — `__init__.py` /
   `.pth` / extension activation scripts that fetch + exec.
5. **reverse shell** — narrow argv shapes (`bash -i >& /dev/tcp/…`,
   `nc -e`, Python `socket+pty.spawn`).

Plus four threat classes off the package-manager axis: browser cookie
+ local-data exfil, OAuth phishing via `chrome.identity.launchWebAuthFlow`,
MV3 MAIN-world injection, and the genuinely new threat class of
hidden-Unicode prompt injection of AI-assistant config files.

---

## Repository layout

```
README.md            This file
ARCHITECTURE.md      Compact system overview
METHODOLOGY.md       Loop walkthrough + cost data + open work
DETECTORS.md         Per-detector rule tables + iteration history
ECOSYSTEMS.md        Per-surface enumeration paths

src/autoextdetector/ Framework code
  __main__.py        scan-host + list-surfaces entry points
  surfaces.py        Where to look: 52 macOS surfaces, 9 ecosystems
  driver.py          init-incident / repair / synth-repair CLI
  synth.py           LLM call + fenced-block extraction
  validate.py        Sandboxed subprocess runner + Pareto grader
  experiment.py      Journal record + decide(keep/discard)
  verdict.py         Tiny shared Verdict + Risk types
  scanio.py          Shared file-read primitives (one read-cap policy
                     + overlapping chunk streamer) used by all detectors
  tui.py             Live progress / HITs / surfaces-scanned table
  _runner.py         Import deny-list + resource limits
  poison.py          Prevents eval-case leakage into synth prompt

tools/
  promote_refactor.py  Promote a behavior-neutral detector refactor as a
                     proper snapshot+journal entry (clean + no-case-drop gate)

detectors/<INCIDENT>/
  current.py         Symlink to the latest kept snapshot
  <timestamp>.py     One file per journaled synth/repair attempt
  journal.jsonl      Append-only audit trail

skills/              The playbooks: §1 threat model, §2 signal table,
                     §3 detector contract, §4 out-of-scope
eval/cases/          Held-out corpus. Each case is one input dir +
                     expected.json with verdict + incident_id
eval/manifest.json   Active cases (cases not listed are ignored)
policies/active/     Synth system prompt + meta (model, temperature)

docs/                Internal design notes (program, boundary, status)
demo/                Early prototype scripts
worklog.md           Chronological build log of the framework's
                     initial five-day buildout
```

---

## Status and intent

Active development. The 14 detectors all pass their per-incident eval
corpora at precision = recall = 1.0 and run clean on the author's
machine (a real developer endpoint with VS Code extensions, Safari
WebExtensions, ~170 cached crates, ~30 PyPI packages, 46 AI-config
files). Three of the detectors include explicit hand-tightening
journaled after real-world FPs surfaced (LastPass, GitHub Copilot
Chat, ms-python.python's PET helper).

The framework is published as a reference implementation of a defense
posture, not as a turn-key SaaS. The intended audience is detection
engineers and security-platform builders who want to fork the skill
authoring + synth + journal pattern.

---

## Contributing

The most useful contributions are not code:

1. **A new skill** for a threat class the current 14 don't cover.
   Use any existing `skills/malicious-*.md` as a template.
2. **A new surface walker** for an ecosystem the framework doesn't
   yet enumerate (Go modules, RubyGems, Composer, JetBrains plugins).
   ~30 lines in `surfaces.py` plus one entry in `probe_all()`.
3. **A real-world FP report** with the failing case attached as
   evidence. Add a benign eval case and (optionally) propose the
   tightening hypothesis. The framework's repair flow handles the
   rest.

Code contributions welcome too. Prefer small focused PRs; each new
detector lives in its own incident directory and doesn't intersect
the others.

---

## License

MIT. See `LICENSE`.

---

## Acknowledgments

- **OSV.dev** (Google) for the public daily-refreshed advisory mirror
  that made the cluster analysis possible.
- **Socket.dev** for the TrapDoor disclosure (May 2026) that validated
  the npm + PyPI + Crates threat-class coverage end-to-end.
- **Perplexity's Bumblebee** as the natural inventory-side companion
  to this framework's behavioural-detection side.
- **The Anthropic API** (Claude Opus 4.7) is the LLM behind the synth
  loop. The framework's design — deterministic gating, sandboxed
  validation, append-only journal — was chosen precisely so the
  scan-time path doesn't depend on the model.
