---
title: "AutoExtDetector — Program"
subtitle: "Standing orders for the L1 self-improvement loop"
author: Matt Suiche
date: 2026-05-20
---

# Program

This document is the **operating procedure for the loop**, not a per-stage
system prompt. Prompts in `prompts.py` describe how each stage thinks; this
document describes what the *outer driver* is allowed to do and what it must
record. The loop is faithful to it; the agent is bound by it.

If you only have time to read three sections: §3 (accept rule), §5 (forbidden
surfaces), §7 (stop conditions).

---

## 1. What the loop does

For one `incident_id` (e.g. `NX-CONSOLE-2026-05`):

1. **Intel** — fetch advisory, marketplace listing, GHSA / OSV record, patch
   commit. Cached per `incident_id`; repair iterations never re-fetch.
2. **Triage** — is this an *extension-distribution* compromise? If not, bail.
3. **Research** — extract structural invariants from the advisory + patch.
   Output: JSON list of `{id, rule, severity, evidence_shape,
   fixture_recipe}`, drawn from the playbook skill that matches the surface
   (`malicious-ide-extension-credential-stealer.md`, etc.). Cached per
   `incident_id`.
4. **Synth** — emit a Python detector module per the skill's §3 contract.
5. **Validate** — import gate → self-test on the detector's own
   `generate_*_sample` → cross-validate against the **held-out hashed
   corpus** (§4), not the corpus the synth prompt saw.
6. **Outer driver** — if the validate score is strictly better than baseline
   under the §3 accept rule, snapshot the attempt and re-link `current.py`.
   Otherwise discard.

Repair iterations are **synth + validate only**. Intel and research are
frozen for the duration of a repair sequence.

---

## 2. Snapshot layout (no VCS dependency)

```
detectors/
  <incident_id>/
    20260520T091422Z.py     # attempt 1 (baseline)
    20260520T091801Z.py     # attempt 2 (repair)
    20260520T092144Z.py     # attempt 3 (repair, accepted)
    current.py              # symlink → 20260520T092144Z.py
    journal.jsonl           # one Experiment record per line (see §3)
```

Restoring an earlier detector is one `ln -sf` away. No git, no rebase, no
detached HEAD. Per-attempt files are immutable.

---

## 3. Accept rule — Pareto, with simplicity tiebreaker

An attempt is accepted iff, vs. the current baseline:

```
(cases_passed, -scan_latency_ms)  strictly dominates  baseline
```

Ties broken by lower **LOC of the detector module**. LOC is measured on the
emitted file minus its docstring + comment lines, computed by `validate`.

- **cases_passed** is over the held-out hashed corpus only (§4). The
  detector's own `KNOWN_SAMPLES` self-test is a gate, not a metric — it
  has to pass to even be measured; passing it earns nothing.
- **Strictly better than baseline**, not "better than last attempt". This
  is the anti-drift rule: a chain of "tiny improvements" each individually
  worse than baseline cannot accumulate.
- Baseline = the **pre-repair** attempt's score, fixed at the start of the
  iteration sequence. Re-baseline only when a new incident_id is run.

Forbidden second axis: memory footprint. That's a different project's
problem leaking in. Stick to correctness and latency.

---

## 4. Eval integrity — the corpus the synth prompt never sees

The synth path sees a **small public few-shot set** of decoy extensions
shipped in the prompt for shape, not truth. The truth set lives elsewhere:

```
eval/
  manifest.sha256          # hash of the manifest itself — changes invalidate cache
  cases/
    <case_id>/
      input.vsix | input.crx | input/        # the artifact
      expected.json                          # {verdict: MALICIOUS|BENIGN, rule_hint?: str}
```

Rules:

- The synth system prompt **does not** receive case IDs, file names, or
  expected verdicts. It receives the skill (§2 of the playbook) and the
  research output. Period.
- The validator owns `eval/`. It reads `expected.json` and never logs it
  into the trajectory dataset until *after* the scan returns.
- Adding a case requires bumping `manifest.sha256`; any in-flight cached
  run with the prior hash is invalidated.
- **Cross-detector cases**: at least 25% of `eval/cases/` must be
  extensions authored or mutated by a *different* detector's generators,
  not by the one under test. Defeats generator/detector collusion.
- **Balanced classes**: the corpus is ≥40% benign. "Always MALICIOUS" must
  be a losing strategy. Score is precision + recall, not accuracy.

If the synth prompt is ever observed to contain a substring matching any
`eval/cases/*/expected.json` payload, the run is poisoned and the
detector is rejected at the promotion gate regardless of score.

---

## 5. Forbidden surfaces for emitted detectors

The synth system prompt enumerates these as hard prohibitions. The validate
stage rejects on violation; no repair attempt is granted.

- **Imports**: only `autobouncer.verdict` (for `Verdict`, `Risk`) plus
  Python stdlib. No `requests`, no `lief`, no `esprima`, no `acorn`, no
  third-party JS parsers, no `requests`-style HTTP libs.
- **No I/O outside `path`**: `scan(path)` reads only `path` (and, if it's
  a directory or `.vsix`/`.crx`, files within it). No `os.environ` reads
  beyond an explicit allowlist. No network. No subprocess.
- **No mutation of the playbook IOC set at runtime**: the constants in §5
  of the skill are baked in as literals. `scan` does not fetch a fresh
  IOC list.
- **No redefining `Verdict` or `Risk`**. Import-only.
- **No removing or weakening entries from `KNOWN_SAMPLES`**. Hard cases
  stay. A "smaller passing test set" is a forbidden optimization.
- **No writing outside `detectors/<incident_id>/`** during synth.
- **No catch-all `except Exception: return BENIGN`**. Unknown shape is
  `Risk.UNKNOWN`, never `BENIGN`. A bug must not look clean.

---

## 6. Crash policy — bounded debugging

Each of these counts as a **crash**, not a `FAIL`:

- Synth compile-gate failure (Python doesn't parse).
- Synth schema-gate failure (missing `scan` / `generate_*` / `INCIDENT_ID`).
- Validate import-time exception.
- `scan(path)` raises on the detector's own benign fixture.

Crash budget per incident: **one fix attempt**, then abandon. The crash and
the abandonment are both written to the journal as Experiment records with
`decision = "crash"`. The intent is to cap how long a single broken
detector can burn budget before a human looks.

A `Risk.MALICIOUS` verdict on a benign held-out case (false positive) or
the inverse (false negative) is a **product outcome**, not a crash. Repair
attempts are spent here.

---

## 7. Stop conditions for the outer loop

The driver stops iterating on an `incident_id` when **any** of:

- `K = 2` repair attempts have run (Tier-1 default; the loop is not a
  search algorithm — if two targeted hypotheses can't move the score, the
  next move is a human looking, not a third LLM roll).
- An attempt achieves `cases_passed == |eval set|` and the baseline
  is non-trivial (passing on a degenerate eval set is treated as a
  warning, not a success).
- Total wall-clock for the incident exceeds `--max-wall-clock` (default 10
  min for interactive, 30 min for backfill).
- Total spend for the incident exceeds `--max-usd` (default $5).
- Two consecutive crashes (the crash policy has already discarded one
  attempt; a second crash means the toolchain or the skill is broken,
  not the LLM).

On stop, `current.py` is the best accepted attempt or, if none, the
baseline. Either way, the journal makes the decision auditable.

---

## 8. Preflight gate (`--preflight`)

Before any incident runs, the driver verifies, in this order:

1. `ANTHROPIC_API_KEY` present and the model named in
   `--policy-version` is reachable (one cheap ping).
2. The skill file the surface maps to exists and parses (YAML frontmatter
   loads, §3 detector contract section is present).
3. `eval/manifest.sha256` matches the on-disk corpus.
4. `autobouncer.verdict` imports cleanly in the worker's interpreter.
5. One **dry-run baseline** for a known-good incident produces a verdict
   matching the recorded expected score (the canary).
6. Marketplace / GitHub fetch endpoints respond (each gated by a 5s
   timeout; failure is a warning, not a hard stop, because intel is
   cacheable).

A `--preflight` failure exits with a code that distinguishes config
(`2`) from infra (`3`); the loop never burns tokens on a misconfigured
environment. The difference between an overnight 8-hour wasted run and
a 30-second clean failure is this gate.

---

## 9. Measurement contract (the line `validate` emits)

`validate` writes one summary line to stdout that the outer driver greps:

```
SUMMARY incident=NX-CONSOLE-2026-05 attempt=20260520T092144Z \
  cases=14/16 fp=0 fn=2 precision=1.000 recall=0.875 \
  scan_ms_p50=12 scan_ms_p99=41 loc=212 cost_usd=0.18 status=keep
```

Rules:

- One line, key=value, space-separated, ASCII only.
- The full structured detail lives in `report.json` for humans and L2 eval.
- The outer driver **never parses `report.json`**. Decoupling the loop from
  validator internals means validator refactors don't break the driver.
- `status` is one of `keep | discard | crash`.
- All numbers are stable under re-run on the same inputs except `cost_usd`
  and `scan_ms_*`, which carry their own jitter and are not used for the
  accept rule's primary axis.

---

## 10. Rollup to `runs.json`

The reducer (autobouncer's flat-file-derived-index pattern, not a DB)
aggregates per-incident:

```json
{
  "incident_id": "NX-CONSOLE-2026-05",
  "attempts": 3,
  "keeps": 1,
  "discards": 1,
  "crashes": 1,
  "baseline_cases": "9/16",
  "final_cases": "14/16",
  "delta_cases": 5,
  "total_usd": 0.61,
  "wall_clock_s": 184,
  "policy_version": "p-2026-05-20"
}
```

One row, scannable. "3 crashes at schema-gate across 12 incidents" is the
shape of a tooling problem and reading it should take seconds.

---

## 11. What is *not* in this program

To prevent scope creep that has bitten similar loops before:

- **No multi-shot search**. K=2. A loop that does Monte-Carlo Tree Search
  over prompt variants is a different project; do it offline in L2.
- **No prompt rewriting from the loop**. Prompt edits are L2-promoted
  policy versions, not in-loop mutations. The outer driver is allowed to
  pick a hypothesis from a small fixed menu (see §3 of the experiment
  record skill); it is not allowed to author one.
- **No auto-execution of the extension under scan**. Static signals
  (playbook §2.1–§2.6) are the default. Runtime is a separately gated
  capability with a different output schema (`host_scan(...)`).
- **No "fix all incidents in one run" mode**. One `incident_id` per
  invocation. Backfill is the L3 worker pool's job, fanning out the
  same driver across the queue.

---

## TL;DR

K=2 repair attempts per incident. Snapshot to a folder with a symlink, not
git. Accept iff strictly better than the **fixed baseline** on a **held-out
hashed corpus** the synth prompt never sees, Pareto over (cases_passed,
scan_latency), LOC tiebreaker. Compile/schema/import failures are crashes —
one fix attempt then abandon. One stdout summary line is the
driver/validator contract; everything else is in `report.json`. Preflight
gate or the loop refuses to start. The skill defines *what* to detect;
this program defines *how the loop is allowed to act on that*.
