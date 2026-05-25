# Architecture and Operating Model

This document is the short version of how `autoextdetector` works:
the pipeline, what uses the LLM and what doesn't, how the system
adapts, and the current scale. For the detailed loop walkthrough see
`METHODOLOGY.md`; for the rule tables per detector see
`DETECTORS.md`; for the on-disk surfaces see `ECOSYSTEMS.md`.

---

## The pipeline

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

Five conceptually distinct steps:

1. **Skill** — a markdown playbook describing the threat class.
   §1 threat model, §2 signal table (rule id → regex), §3 detector
   contract, §4 out-of-scope. Human-authored. Curated, not generated.
2. **Synth** — one Claude API call per attempt. Inputs: the skill,
   the parent detector source (if repairing), the failing-case list
   (`case_id` + expected/actual risk, never case contents). Output:
   a fenced Python block. ~$0.40–$0.80 per attempt on Opus 4.7.
3. **Validate** — runs the candidate detector in a subprocess sandbox
   (`_runner.py` blocks `socket` / `urllib.request` / `subprocess` /
   `ctypes` at import time) against the held-out eval corpus.
   Computes precision / recall / p50 / p99.
4. **Decide** — Pareto rule (`experiment.decide()`): keep iff strictly
   better than the original baseline *and* not worse than the most
   recent kept attempt. Both checks are deterministic.
5. **Scan-host** — at runtime: `surfaces.probe_all()` walks 52 macOS
   roots, yields one `Installation` per package / extension found,
   runs every detector against every matching install (filtered by
   `APPLIES_TO_KINDS`).

---

## What uses the LLM and what doesn't

| Step | LLM? | Why |
|---|---|---|
| Skill authoring | no | Curated by humans from OSV / incident data |
| Synthesizing the detector code | **yes** | Claude writes the Python regexes |
| Validate (running the detector) | no | Pure regex + structural checks in a sandbox |
| Decide keep / reject | no | Deterministic Pareto on metrics |
| Scan-host runtime | **no** | Plain Python; p50 latency single-digit ms |
| Surface enumeration | no | `os.path.isdir` + `os.listdir` |
| Match-preview rendering | no | Static rule → pattern table |

**The LLM writes detectors offline; nothing learned runs at scan time.**
This is the "automated programming with verification" pattern, not
the "ML at scan time" pattern. Once a detector is journaled, it's
static Python with no runtime dependency on the model.

---

## How we adapt

Two complementary loops, both deterministic.

### Detector-side loop — when a new threat class is observed

1. Author a new skill (an afternoon).
2. Write 1–2 benign and 1–2 malicious eval cases.
3. `synth --mode baseline --live` → candidate detector.
4. `init-incident` → validate + journal.
5. If failing cases remain → `synth-repair` with a `hypothesis-kind`
   constraint, repeat until `decide = keep`.

### FP-side loop — when a real-world install triggers a false positive

1. Add the install's shape as a new BENIGN eval case (tagged with the
   incident).
2. `synth-repair --hypothesis-kind tighten-signal` with a precise
   hypothesis, OR hand-fix and journal via `driver repair`.
3. The Pareto check rejects regressions vs the parent automatically.

The two loops compose: a repair iteration that fixes an FP must also
not regress on existing malicious cases. The eval corpus + Pareto
gate enforce this without operator intervention.

---

## Current scale

| Metric | Count |
|---|---:|
| Skills (playbooks) | **14** |
| Detectors (incidents) | **14** |
| Fireable rules across all detectors | **~62** |
| Eval cases (tagged per incident) | **39** |
| Surfaces probed (macOS) | **52** |
| Raw behavioural clusters identified from OSV mining | **9** |
| Consolidated named patterns (post body) | **5** |
| Real-world installs scanned (this machine) | **253** |
| End-to-end scan-host wall | **~10 s** |
| Cumulative LLM spend across all detector work | **~$10** |

---

## Cluster-to-detector map

| OSV raw cluster | Detector(s) |
|---|---|
| install-hook (postinstall / preinstall) | `NPM-PKG-POSTINSTALL-EXFIL` |
| cred-env / `.npmrc` / `.aws` / `.ssh` reads | `NPM-PKG-POSTINSTALL-EXFIL` (sub-rule) |
| `setup.py` subprocess / network | `PYPI-PKG-SETUP-OR-PTH-HOOK` |
| `.pth` auto-import persistence | `PYPI-PKG-SETUP-OR-PTH-HOOK` |
| wallet drain | `NPM-PKG-WALLET-DRAIN` (34 named wallet IDs + generic heuristic) |
| webhook destination | `BROWSER-EXT-WEBHOOK-EXFIL` + `PYPI-PKG-WEBHOOK-EXFIL` (shared host allowlist) |
| reverse shell | `PYPI-PKG-REVERSE-SHELL` |
| typosquat | (out of scope — Bumblebee territory) |
| dependency confusion | (out of scope — name-curation problem) |

Three threat classes *not* on the OSV/npm/PyPI axis but covered:

- Browser cookie / local-data exfil
  (`BROWSER-MV3-COOKIE-STEALER`, `BROWSER-LOCAL-DATA-EXFIL`).
- OAuth-phishing extensions (`BROWSER-EXT-OAUTH-PHISH`).
- MV3 page-context injection (`BROWSER-EXT-PAGE-CONTEXT-INJECT`).
- IDE native-messaging helper exfil
  (`IDE-EXT-NATIVE-MESSAGING-EXFIL`).
- The original Nx Console family (`NX-CONSOLE-2026-05`).
- Rust `build.rs` exfil (`CRATES-BUILD-SCRIPT-EXFIL`).
- The genuinely new AI-config prompt-injection class
  (`AI-CONFIG-PROMPT-INJECTION`).

---

## One-line summary

**5 named patterns → 9 raw OSV clusters → 14 detectors → ~62 rules**
today, and the framework adapts by feeding observed FPs and FNs back
through a deterministic synth → validate → decide loop that journals
every attempt.
