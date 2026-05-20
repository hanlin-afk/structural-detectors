---
title: "AutoExtDetector — Host/Guest Boundary"
subtitle: "What's frozen, what each L-loop is allowed to mutate, and where the leaks were"
author: Matt Suiche
date: 2026-05-20
---

# Boundary

This document is load-bearing. Every file in the repo is either **host**
(frozen, trusted infrastructure) or **guest** (mutable, owned by exactly
one L-loop). The framework's correctness rests on that line never being
crossed. If you're about to add a file and can't say which side it's on,
stop and decide first.

---

## The two-line summary

- **Host**: `verdict.py`, `validate.py`, `_runner.py`, `eval/`, the
  promotion gate (forthcoming), the defensive-framing checker
  (forthcoming). Frozen, trusted, immutable across L-loop iterations.
  Mutations to these files are ordinary repo changes, not loop steps.
- **Guest**: `detectors/<incident>/`, `skills/`, `policies/<v>/`. Each
  directory is owned by exactly one L-loop. Every mutation is an
  **immutable append** plus a pointer move (a symlink, a manifest entry,
  a registry bump). No retroactive edits.

---

## L-loop ownership map

| Loop | Owns | Mutation it's allowed to make | Reads |
|---|---|---|---|
| L1 | `detectors/<incident>/` | Append new `<timestamp>.py` snapshot; re-point `current.py` symlink iff strictly better than the fixed baseline under the Pareto rule (`program.md` §3) | Cached intel/triage/research output; the **score** emitted by `validate.py`. Never reads `eval/` directly. |
| L2 | `skills/` | Admit / retire **primitives** in the playbook skill (a §2-style rule id with a regex/structural recipe). Never edits the primitive's wording mid-flight. Reads L1 journal aggregates. | L1 trajectory dataset (`detectors/<incident>/journal.jsonl` across many incidents). |
| L3 | `policies/<version>/` | Bump the active pin among versioned, frozen prompt sets. New version = new directory, old versions stay readable. Highest-rigor promotion gate. | L1 journal + the held-out eval set + the unexplained-jump detector (see §4 of `program.md`). |

The L-loops never mutate each other's surfaces. L2 cannot rewrite a
detector. L1 cannot add a primitive to a skill. L3 cannot edit either —
it pins a fixed policy that the L1 worker pool runs under.

---

## What lives where (current tree, annotated)

```
autoextdetector/
  advisory-001.md                        HOST   primary intel, immutable
  blogpost-001.md                        HOST   primary intel, immutable
  skills/                                GUEST/L2  admitted primitives
    malicious-ide-extension-…stealer.md  GUEST/L2  one playbook per surface class
    experiment-record.md                 HOST   schema spec — frozen contract
  docs/
    program.md                           HOST   operating procedure, frozen
    boundary.md                          HOST   this file
  src/autoextdetector/
    __init__.py                          HOST   re-exports verdict surface
    verdict.py                           HOST   the only guest-reachable type
    validate.py                          HOST   scorer + SUMMARY emitter
    _runner.py                           HOST   subprocess sandbox + deny-list
    experiment.py                        HOST   journal schema + decide()
    driver.py                            HOST   L1 outer-loop orchestrator
    poison.py                            HOST   eval-holdout leak linter
    surfaces.py                          HOST   IDE/browser enumerator
    __main__.py                          HOST   operator CLI
  eval/                                  HOST   L1-visible corpus (failure context allowed)
    manifest.json                        HOST   case index, hashed
    cases/<id>/                          HOST   input + expected.json
  eval-holdout/                          HOST   L3-only corpus (LLM never sees)
    manifest.json                        HOST
    cases/<id>/                          HOST
  detectors/                             GUEST/L1
    <incident>/
      <timestamp>.py                     GUEST/L1  immutable snapshot
      current.py -> <timestamp>.py       GUEST/L1  symlink
      journal.jsonl                      GUEST/L1  immutable append-only
  policies/                              GUEST/L3
    <version>/                           GUEST/L3  frozen prompt set
      synth_system.md                    GUEST/L3
      meta.json                          GUEST/L3
    active -> <version>                  GUEST/L3  promotion = symlink change
```

---

## The three boundary leaks — what they are, how they're closed

Status as of 2026-05-20. Each leak gets a fix and a verification path.

### Leak 1 — Eval inside the prompt

**Shape.** A synth system prompt that enumerates corpus filenames *and*
their expected verdicts puts the truth set inside a surface L3 mutates.
At scale, "improve the policy" degenerates into "memorize the answer
key" and the eval becomes ceremonial.

**Fix.** Two-tier eval split, plus a host-owned linter:

1. **`eval/`** (L1-visible). The cases L1 scores against. Failure
   context from these cases IS shown to the synth/repair prompt — the
   LLM needs to know what it failed on to repair it. This tier is the
   product loop's measurement; some leakage into the policy is
   unavoidable here by design.
2. **`eval-holdout/`** (L3-only). Cases no synth call ever sees. Used
   exclusively by the promotion gate to detect "unexplained jumps" — a
   policy that scores better here without a corresponding shift in
   per-`hypothesis_kind` deltas (`program.md` §4) is almost always
   evidence of `eval/` overfitting and is rejected.
3. **`poison.py`** (host-owned linter). Scans every file in
   `policies/<version>/` for substrings distinctive to
   `eval-holdout/`: case ids, `rule_hint` strings, long `note`
   sentences. Any match is a hard rejection — the policy never reaches
   a synth call. This is the structural enforcement of the boundary;
   the unexplained-jump check is the statistical backstop.

**Status.** Closed structurally today. `policies/p-bootstrap-1/`
exists and passes the checker (`CLEAN no violations`). Verified: when
the held-out case id or rule_hint is deliberately injected into
`synth_system.md`, the checker rejects with exit=1 and names both
violations. The unexplained-jump statistical check lands when the L3
promotion gate is built — until then, the structural checker is the
sole defense, which is enough for a single-policy bootstrap.

### Leak 2 — Detector grades itself

**Shape.** A detector ships its own `KNOWN_SAMPLES` and its own
`generate_benign_sample` / `generate_malicious_sample`. If the held-out
score also comes from those fixtures, the guest authored its own
report card.

**Fix.** Two-tier validation, by contract:

1. **Self-test gate** (`program.md` §3). Uses `KNOWN_SAMPLES` and the
   detector's own generators. Required to pass. **Earns nothing** — a
   detector that passes only its self-test scores zero.
2. **Held-out scoring** (`validate.py`). Uses **only** `eval/cases/`,
   which is host-authored and which the detector never sees a list of.
   This is what enters the journal and what the Pareto accept rule
   compares.

`validate.py` enforces this by reading `eval/manifest.json` itself; the
detector's `KNOWN_SAMPLES` field is never inspected during scoring.

**Status.** Closed. The current `nx_console_2026_05.py` still ships
`KNOWN_SAMPLES` (for the future self-test gate) but `validate.py` does
not read it.

### Leak 3 — Generated code reaches the host at import

**Shape.** `importlib.util.spec_from_file_location(...).exec_module(mod)`
runs detector code in-process, with the host's full filesystem and
network reach. `import os; os.unlink('host/validate.py')` at import time
is a viable attack.

**Fix.** Two layers:

1. **Subprocess isolation.** `_runner.py` is a fresh process per (detector,
   case). Crashes / OOM / hangs are bounded by the parent's
   `subprocess.run(timeout=...)`. Resource limits (`RLIMIT_AS`,
   `RLIMIT_CPU`, `RLIMIT_NOFILE`) applied in the child.
2. **Import deny-list** on `sys.meta_path`. Top-level modules that a
   structural static detector has no legitimate use for are rejected at
   `find_spec`: `socket, ssl, http, urllib, requests, httpx, subprocess,
   pty, asyncio, ctypes, cffi, multiprocessing, concurrent, smtplib`,
   etc. The list is a deny-list because the detector legitimately needs
   `os` / `os.path` / `os.walk` — those are not the boundary.

**Status.** Closed at the import layer. Verified: a detector that
`import socket`s crashes every case at `import-denied` and the validator
reports `status=crash`. The boundary at the filesystem layer
(stopping `os.unlink` on host files the child has write permission to)
requires an OS sandbox (gVisor / sandbox-exec / bwrap) — that's
deployment-side, not Python-side. `_runner.py` is the in-process layer
those wrap.

---

## Mutation rules — concrete, per surface

### Detectors (L1, `detectors/<incident>/`)

- Filename: `<UTC-ISO-compact>.py`, e.g. `20260520T092144Z.py`. Never
  reused, never edited after write.
- Symlink: `current.py -> <best-attempt>.py`. Re-pointed only when the
  Pareto accept rule fires (`program.md` §3, `experiment-record.md` §4).
- Journal: `journal.jsonl`, append-only, one record per attempt. JSONL
  ordering must match attempt-id ordering — the reducer relies on it.

### Skills (L2, `skills/`)

- One file per surface class (`malicious-ide-extension-credential-stealer.md`,
  a `browser-session-hijacker.md` when added, etc.). YAML frontmatter is
  the machine-readable identity; body is the playbook the agent reads.
- L2 modifies the §2 primitive list. Add a new rule id under the right
  subsection. **Never edit an existing rule id's regex** — retire and
  add a successor (`error-code-allowlist-v2`) so detectors that reference
  the prior id still parse.
- Skill files are versioned by content hash. The trajectory dataset
  records which content hash was active for each detector attempt.

### Policies (L3, `policies/<version>/`) — forthcoming

- Each version is a new directory with the full prompt set. Never
  edit an existing version's files.
- An `active` symlink points at the version the L1 worker pool runs
  under. Promotion is a symlink change, gated by the promotion gate
  reading the L1 journal.
- The unexplained-jump check (`program.md` §4) is the key promotion
  signal: an aggregate score jump with no corresponding shift in the
  per-`hypothesis_kind` deltas is treated as eval-set leakage, not
  improvement.

---

## What this buys us

- **Auditability.** Any detector, any score, any decision can be replayed
  from the journal + the content hash of the policy that produced it.
  No mutable shared state to reconstruct.
- **Roll-back.** A bad promotion is one symlink change away from undone.
  No detectors are lost — every snapshot is on disk.
- **Trust in the ratchet.** The Pareto accept rule is only as
  trustworthy as the score. The score is only as trustworthy as the
  held-out set the detector never saw. Leak 1 + Leak 2 closures are
  what make the ratchet earn its keep.
- **Bounded blast radius.** A guest detector cannot delete `validate.py`
  at import time. It cannot phone home. It cannot fork off persistence.
  It can compute, return a Verdict, and exit.

---

## TL;DR

Host: `verdict.py`, `validate.py`, `_runner.py`, `eval/`, this doc.
Guest: `detectors/`, `skills/`, `policies/`. Each guest surface owned
by exactly one L-loop, every mutation an immutable append plus a
pointer move. The three known leaks — eval-in-prompt, detector-grades-
itself, generated-code-imports-anything — are the boundary work; the
first is gated on L3 landing, the other two are closed today.
