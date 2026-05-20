"""Experiment record — implementation of the contract in
``skills/experiment-record.md``. Frozen, JSON-serializable, append-only
to ``detectors/<incident>/journal.jsonl``.
"""

from __future__ import annotations

import dataclasses
import json
import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class Experiment:
    # identity
    incident_id: str
    attempt_id: str
    parent_attempt_id: Optional[str]
    iteration_idx: int
    policy_version: str
    pipeline_version: str

    # hypothesis (forced, one of the menu in skills/experiment-record.md §3)
    hypothesis: str
    hypothesis_kind: str

    # artifact
    source_path: str
    source_sha256: str
    diff_vs_parent: Optional[str]
    loc: int

    # score (from the held-out hashed corpus)
    eval_manifest_sha256: str
    cases_total: int
    cases_passed: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    scan_ms_p50: float
    scan_ms_p99: float

    # baseline comparison (fixed for the sequence)
    baseline_attempt_id: str
    score_delta_cases: int
    score_delta_latency_ms_p50: float

    # decision
    decision: str          # "keep" | "discard" | "crash"
    crash_stage: str       # "none" | "compile" | "schema" | "import" | "self_test"
    crash_excerpt: Optional[str]

    # cost
    tokens_in: int
    tokens_out: int
    cost_usd: float
    wall_clock_s: float

    # observability
    forbidden_violations: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(dataclasses.asdict(self), separators=(",", ":"))


_LATENCY_JITTER_TOL = 0.05  # ±5% — two latencies within this band are "equal"


def _latency_eq(a: float, b: float) -> bool:
    return abs(a - b) / max(a, b, 1e-9) <= _LATENCY_JITTER_TOL


def decide(cand_agg: dict, baseline: Experiment) -> str:
    """Pareto accept rule from skills/experiment-record.md §4.

    Latency is compared with a ±5% jitter band so sub-millisecond noise on
    scan_ms_p50 doesn't reject a correctness improvement. Within the band
    the two latencies are treated as equal.
    """
    cp, bp = cand_agg["cases_passed"], baseline.cases_passed
    cl, bl = cand_agg["scan_ms_p50"], baseline.scan_ms_p50
    co, bo = cand_agg["loc"], baseline.loc

    latency_equal = _latency_eq(cl, bl)
    latency_faster = cl < bl and not latency_equal
    latency_equal_or_faster = cl < bl or latency_equal

    if cp > bp and latency_equal_or_faster:
        return "keep"
    if cp == bp and latency_faster:
        return "keep"
    if cp == bp and latency_equal and co < bo:
        return "keep"
    return "discard"


def write_record(journal_path: str, exp: Experiment) -> None:
    """Append-only. One record per line. Never re-orders or rewrites."""
    with open(journal_path, "a", encoding="utf-8") as f:
        f.write(exp.to_json())
        f.write("\n")


def read_records(journal_path: str) -> list[dict]:
    out: list[dict] = []
    if not os.path.exists(journal_path):
        return out
    with open(journal_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def baseline_record(journal_path: str) -> Optional[Experiment]:
    """Return the iteration_idx=0 record (the fixed baseline) or None."""
    for rec in read_records(journal_path):
        if rec.get("iteration_idx") == 0:
            return Experiment(**rec)
    return None
