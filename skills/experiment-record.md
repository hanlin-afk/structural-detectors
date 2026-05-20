---
name: experiment-record
description: Schema and journaling contract for one self-improvement iteration. Every synth+validate attempt emits exactly one Experiment record to detectors/<incident_id>/journal.jsonl. Without this, the L1 loop runs but its trajectory is unreadable and L2 has nothing to learn from.
status: required
consumers:
  - outer driver (accept/reject decision, stop condition)
  - L2 eval harness (offline policy comparison)
  - L3 runs.json reducer (per-incident rollup)
---

# Experiment record

One record per **attempt** (synth → validate, including crashes). The
record is the atomic unit of the loop: the accept rule reads it, the L2
eval harness aggregates it, the human reviewer audits it. Get its shape
right before iterating; reshaping the journal after thousands of runs is
exactly the kind of migration the flat-file design is supposed to avoid.

This is a **skill** because the synth agent must read it to produce the
hypothesis string and the diff annotation. The dataclass implementation
lives in `autobouncer.metrics` (or its autoextdetector analog), but the
*contract* lives here.

---

## 1. Dataclass

```python
from dataclasses import dataclass, field
from typing import Literal, Optional

Decision = Literal["keep", "discard", "crash"]
CrashStage = Literal["compile", "schema", "import", "self_test", "none"]

@dataclass(frozen=True)
class Experiment:
    # --- identity ---
    incident_id: str               # "NX-CONSOLE-2026-05"
    attempt_id: str                # ISO8601 compact, e.g. "20260520T092144Z"
    parent_attempt_id: Optional[str]   # None for baseline; previous attempt_id otherwise
    iteration_idx: int             # 0 = baseline, 1 = first repair, ...
    policy_version: str            # e.g. "p-2026-05-20" — pinned for the whole sequence
    pipeline_version: str          # commit-ish of the framework code

    # --- the hypothesis (one sentence, agent-authored) ---
    hypothesis: str                # see §3 — required, non-empty, < 240 chars
    hypothesis_kind: str           # one of the fixed menu in §3

    # --- artifact ---
    source_path: str               # detectors/<incident>/<attempt_id>.py
    source_sha256: str             # of the emitted module
    diff_vs_parent: Optional[str]  # unified diff vs parent_attempt_id's module (None for baseline)
    loc: int                       # code lines only (no docstring/comment lines)

    # --- score (from the held-out hashed corpus) ---
    eval_manifest_sha256: str      # which corpus was used; pins reproducibility
    cases_total: int
    cases_passed: int
    false_positives: int
    false_negatives: int
    precision: float               # 0.0 if undefined
    recall: float                  # 0.0 if undefined
    scan_ms_p50: float
    scan_ms_p99: float

    # --- baseline comparison (pre-repair anchor, fixed for the sequence) ---
    baseline_attempt_id: str       # the iteration_idx=0 attempt this is compared to
    score_delta_cases: int         # cases_passed - baseline.cases_passed (signed)
    score_delta_latency_ms_p50: float   # signed, negative is good

    # --- decision ---
    decision: Decision
    crash_stage: CrashStage        # "none" unless decision == "crash"
    crash_excerpt: Optional[str]   # first 1KB of the failing traceback if crash, else None

    # --- cost ---
    tokens_in: int
    tokens_out: int
    cost_usd: float
    wall_clock_s: float

    # --- observability extras ---
    forbidden_violations: list[str] = field(default_factory=list)   # §5 of program.md ids
    notes: list[str] = field(default_factory=list)                  # validator annotations
```

**`frozen=True` is load-bearing.** Records are immutable once written. A
later pass that "corrects" a record retroactively is exactly the failure
mode that destroys trust in the journal.

---

## 2. Storage

One JSON object per line, in `detectors/<incident_id>/journal.jsonl`,
appended **only after** the attempt's decision is finalized (i.e. after
the validate stage emits its summary line — see `program.md` §9). No
partial records. Lock-free append is safe because:

- each attempt has a unique `attempt_id` (ISO8601 + entropy if needed),
- the file is opened `O_APPEND`,
- records never reference each other by file position, only by
  `attempt_id`.

The reducer (`runs.json`) is a *derived* artifact rebuilt from the
journals; it is never the source of truth.

---

## 3. Hypothesis — one sentence, fixed menu

Without a forced hypothesis, repair iterations devolve into "try
something else" and the journal becomes useless. With it, every attempt
is a small experiment that either confirms or disconfirms something.

The synth system prompt requires:

1. `hypothesis_kind`, picked from this fixed menu:

   | kind | use when |
   |---|---|
   | `add-signal` | adding a new check from playbook §2 (cite the rule id) |
   | `tighten-signal` | an existing check is too lax (false negative on a held-out case) |
   | `loosen-signal` | an existing check is too strict (false positive on a benign case) |
   | `fix-crash` | the previous attempt crashed; the change is structural |
   | `simplify` | same score expected, lower LOC, used after a `keep` |
   | `latency` | same score expected, lower scan_ms, used after a `keep` |

   The kind constrains what changes are allowed in the diff. `simplify`
   and `latency` are not allowed to change the set of rules emitted —
   `validate` checks that the set of `Verdict.rule` literals is unchanged
   vs parent. The outer driver enforces by rejecting a `simplify`
   attempt that scores differently than its parent.

2. `hypothesis`, one sentence < 240 chars, plain English. Examples:

   - `add-signal`: "Adding playbook 2.2 rule `error-code-allowlist` —
     two false negatives in the held-out set both contained the literal
     `new Set([127, 9009])` and were not flagged."
   - `tighten-signal`: "Requiring the 40-hex SHA in `npx-github-sha-from-
     activation` to be reachable from `activate` (not anywhere in the
     file) — current rule fires on legitimate test fixtures."
   - `fix-crash`: "Previous attempt crashed at schema-gate because
     `INCIDENT_ID` was named `CVE_ID`; renaming, no logic change."

The L2 eval harness later clusters attempts by `(hypothesis_kind,
score_delta_cases)`. That is the data shape that makes "which kinds of
edits actually move the score" answerable. Without the forced menu, it
isn't.

---

## 4. Decision algebra

The outer driver computes `decision` from the score + crash state.
Implement it once, in one place; the formula is short enough to put here
verbatim:

```
if crash_stage != "none":
    return "crash"

if cases_passed < KNOWN_SAMPLES_required:    # self-test gate
    return "discard"

if iteration_idx == 0:
    return "keep"                            # baseline always stored

# Latency comparison uses a ±5% jitter band: two p50 measurements within
# 5% of each other are treated as equal. Without this, a correctness
# improvement (more cases pass) is rejected when scan_ms_p50 happens to
# wobble up by a fraction of a millisecond — measurement noise winning
# over a real product gain. The 5% threshold is well above observed
# subprocess-spawn jitter and well below any change that would actually
# matter operationally.
latency_equal = abs(scan_ms_p50 - baseline.scan_ms_p50) / max(scan_ms_p50, baseline.scan_ms_p50) <= 0.05
latency_faster = scan_ms_p50 < baseline.scan_ms_p50 and not latency_equal
latency_equal_or_faster = scan_ms_p50 < baseline.scan_ms_p50 or latency_equal

# Pareto, strictly better than baseline (with jitter band):
if cases_passed >  baseline.cases_passed and latency_equal_or_faster:
    return "keep"
if cases_passed == baseline.cases_passed and latency_faster:
    return "keep"

# Simplicity tiebreaker on a latency-jitter tie:
if (cases_passed == baseline.cases_passed
        and latency_equal
        and loc < baseline.loc):
    return "keep"

return "discard"
```

A `keep` retargets `current.py` to this attempt's `source_path`. A
`discard` leaves `current.py` alone. A `crash` leaves `current.py` alone
and increments the per-incident crash counter; two crashes in a row stop
the loop (`program.md` §7).

The journal records the **outcome**, not the symlink state. The symlink
is derivable from the journal by replaying decisions.

---

## 5. Diff representation

`diff_vs_parent` is a unified diff (`difflib.unified_diff` is fine — the
program is stdlib-only on the detector side, not on the framework side)
between the parent attempt's source and this attempt's source, with
three lines of context. Stored inline in the journal record, not as a
separate file. Records are still ~few KB each — the constraint that
matters is *one append per attempt*, not byte size.

The reason the diff lives in the record, not as a separate `.diff`
file: replaying the journal must reconstruct the full state without
chasing sibling files. Self-contained records survive future storage
changes.

For the baseline (`iteration_idx == 0`), `diff_vs_parent` is `None`.

---

## 6. What the L2 harness reads

L2 is offline; it ingests journals across many incidents and many
policy versions. The queries it needs to answer cheaply:

- **Per `policy_version`**: aggregate cases_passed, total_usd, crash
  rate. The promotion gate's primary input.
- **Per `hypothesis_kind`**: distribution of `score_delta_cases`.
  Tells you which kinds of edits are actually working.
- **Per `incident_id`**: longest accepted chain, median attempts to
  first keep. Tells you which incidents are hard.
- **Unexplained-jump detector**: a `policy_version` whose aggregate
  score jumps with no corresponding shift in per-kind deltas is
  almost always evidence the eval set leaked into the prompt. The
  promotion gate must block this — see `program.md` §4 and the
  autobouncer rsi-agent.md "no unexplained jump" rule.

The journal is the **only** input to L2. The synth prompt, the research
output, and the detector source are all addressable from the journal
(by `source_sha256` and `policy_version`). Trajectory dataset = the
union of all journals, partitioned by date/policy_version.

---

## 7. Backwards-incompatible changes to this schema

Add fields freely. Removing or renaming a field requires:

1. A new `schema_version` field on the record (currently implicit `1`).
2. A reader in the L2 harness that handles both versions.
3. No retroactive rewriting of existing records.

The constraint exists because journals from a year ago are still the
primary source of truth for "did this policy version actually regress?"
A field rename that loses old data is worse than the field name being
imperfect.

---

## TL;DR

One record per attempt, immutable, JSONL-appended, with: identity
(incident + attempt + parent + policy), one-sentence hypothesis from a
fixed menu, source hash + diff, score on the held-out hashed corpus,
delta vs the fixed baseline, decision under a Pareto accept rule with
LOC tiebreaker, and cost. `frozen=True`. The journal is the trajectory
dataset; `runs.json` is a derived rollup; `current.py` is a derived
symlink. Without this record the loop runs but isn't an experiment, and
L2 has nothing to learn from.
