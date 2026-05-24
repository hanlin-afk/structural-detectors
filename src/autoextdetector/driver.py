"""L1 outer-loop driver — owns ``detectors/<incident>/``.

Two subcommands:

- ``init-incident`` — convert a flat detector source into the per-incident
  snapshot layout (``program.md`` §2), validate it, write the baseline
  Experiment record (iteration_idx=0). Always ``decision=keep`` for the
  baseline; everything subsequent compares against it.

- ``repair`` — accept a candidate detector (typically the output of a
  synth call; for demos and tests, a hand-authored patch), copy it as a
  new immutable snapshot, validate, run the Pareto decision in
  ``experiment.decide``, write the Experiment record, and re-point
  ``current.py`` iff ``decision=keep``.

The synth stage itself is not in this module. The driver is
synth-agnostic — it accepts a path to a candidate ``.py``. Wiring an LLM
or any other generator on top is a separate concern.
"""

from __future__ import annotations

import argparse
import dataclasses
import difflib
import hashlib
import os
import shutil
import sys
import time
from typing import Optional

import tempfile

from autoextdetector import experiment as ex
from autoextdetector import synth as syn
from autoextdetector import validate as v


def _utc_compact() -> str:
    # Microsecond precision — collisions are the immutable-snapshot
    # invariant's worst enemy. Two attempts in the same wall second
    # would otherwise overwrite each other's source file.
    import datetime as _dt
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _compile_gate(path: str) -> Optional[str]:
    """Return a one-line error if compile fails, else None."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            src = f.read()
        compile(src, path, "exec")
        return None
    except SyntaxError as e:
        return f"SyntaxError: {e.msg} (line {e.lineno})"


def _diff(a_path: Optional[str], b_path: str) -> Optional[str]:
    if a_path is None or not os.path.exists(a_path):
        return None
    with open(a_path, "r", encoding="utf-8") as f:
        a = f.readlines()
    with open(b_path, "r", encoding="utf-8") as f:
        b = f.readlines()
    out = "".join(difflib.unified_diff(
        a, b, fromfile=os.path.basename(a_path),
        tofile=os.path.basename(b_path), n=3,
    ))
    return out or None


def _relink_current(inc_dir: str, snap_name: str) -> None:
    cur = os.path.join(inc_dir, "current.py")
    if os.path.lexists(cur):
        os.unlink(cur)
    os.symlink(snap_name, cur)


# ---------------- init-incident ----------------


def init_incident(
    detector_src: str,
    incident_id: str,
    eval_dir: str = "eval",
    detectors_root: str = "detectors",
    policy_version: str = "p-bootstrap-1",
    pipeline_version: str = "pipeline-bootstrap-1",
) -> ex.Experiment:
    inc_dir = os.path.join(detectors_root, incident_id)
    os.makedirs(inc_dir, exist_ok=True)
    journal = os.path.join(inc_dir, "journal.jsonl")
    if ex.baseline_record(journal) is not None:
        raise SystemExit(
            f"baseline already exists at {journal} — refusing to overwrite. "
            f"Use 'repair' to add an attempt."
        )

    attempt_id = _utc_compact()
    snap = os.path.join(inc_dir, f"{attempt_id}.py")
    shutil.copy(detector_src, snap)

    crash = _compile_gate(snap)
    if crash:
        # Baseline failing compile means the input is broken; do not
        # establish a poisoned baseline. Surface the error and stop.
        raise SystemExit(f"compile-gate failed on baseline source: {crash}")

    t0 = time.perf_counter()
    _, agg = v.validate(snap, eval_dir, incident_id)
    wall_s = time.perf_counter() - t0

    _relink_current(inc_dir, f"{attempt_id}.py")

    exp = ex.Experiment(
        incident_id=incident_id,
        attempt_id=attempt_id,
        parent_attempt_id=None,
        iteration_idx=0,
        policy_version=policy_version,
        pipeline_version=pipeline_version,
        hypothesis="baseline; initial synthesis of this detector",
        hypothesis_kind="add-signal",
        source_path=snap,
        source_sha256=_sha256_file(snap),
        diff_vs_parent=None,
        loc=agg["loc"],
        eval_manifest_sha256=agg["manifest_sha256"],
        cases_total=agg["cases_total"],
        cases_passed=agg["cases_passed"],
        false_positives=agg["fp"],
        false_negatives=agg["fn"],
        precision=agg["precision"],
        recall=agg["recall"],
        scan_ms_p50=agg["scan_ms_p50"],
        scan_ms_p99=agg["scan_ms_p99"],
        baseline_attempt_id=attempt_id,
        score_delta_cases=0,
        score_delta_latency_ms_p50=0.0,
        decision="keep",
        crash_stage="none",
        crash_excerpt=None,
        tokens_in=0, tokens_out=0, cost_usd=0.0,
        wall_clock_s=wall_s,
    )
    ex.write_record(journal, exp)
    print(v.emit_summary(agg, attempt_id, "clean"
                         if agg["cases_passed"] == agg["cases_total"] else "fail"))
    return exp


# ---------------- repair ----------------


def repair(
    candidate_src: str,
    incident_id: str,
    hypothesis: str,
    hypothesis_kind: str,
    eval_dir: str = "eval",
    detectors_root: str = "detectors",
    policy_version: str = "p-bootstrap-1",
    pipeline_version: str = "pipeline-bootstrap-1",
) -> ex.Experiment:
    inc_dir = os.path.join(detectors_root, incident_id)
    journal = os.path.join(inc_dir, "journal.jsonl")
    baseline = ex.baseline_record(journal)
    if baseline is None:
        raise SystemExit(f"no baseline at {journal}; run init-incident first")

    records = ex.read_records(journal)
    iteration_idx = len(records)
    parent = records[-1]
    parent_attempt_id = parent["attempt_id"]
    parent_source = parent["source_path"]

    attempt_id = _utc_compact()
    snap = os.path.join(inc_dir, f"{attempt_id}.py")
    shutil.copy(candidate_src, snap)

    crash_stage = "none"
    crash_excerpt: Optional[str] = None
    compile_err = _compile_gate(snap)
    if compile_err:
        crash_stage = "compile"
        crash_excerpt = compile_err
        agg = {
            "incident": incident_id,
            "manifest_sha256": baseline.eval_manifest_sha256,
            "cases_total": baseline.cases_total, "cases_passed": 0,
            "fp": 0, "fn": baseline.cases_total,
            "precision": 0.0, "recall": 0.0,
            "scan_ms_p50": 0.0, "scan_ms_p99": 0.0,
            "loc": 0,
        }
        wall_s = 0.0
    else:
        t0 = time.perf_counter()
        results, agg = v.validate(snap, eval_dir, incident_id)
        wall_s = time.perf_counter() - t0
        # any case crashed in the runner ⇒ count as crash for the driver
        for r in results:
            if r.crash_stage:
                crash_stage = r.crash_stage  # "import-denied" | "scan-crash" | "timeout"
                crash_excerpt = f"{r.case_id}: {r.crash_stage}"
                break

    if crash_stage != "none":
        decision = "crash"
    else:
        prev_kept = ex.previous_kept_record(journal)
        decision = ex.decide(agg, baseline, prev_kept)

    exp = ex.Experiment(
        incident_id=incident_id,
        attempt_id=attempt_id,
        parent_attempt_id=parent_attempt_id,
        iteration_idx=iteration_idx,
        policy_version=policy_version,
        pipeline_version=pipeline_version,
        hypothesis=hypothesis,
        hypothesis_kind=hypothesis_kind,
        source_path=snap,
        source_sha256=_sha256_file(snap),
        diff_vs_parent=_diff(parent_source, snap),
        loc=agg["loc"],
        eval_manifest_sha256=agg["manifest_sha256"],
        cases_total=agg["cases_total"],
        cases_passed=agg["cases_passed"],
        false_positives=agg["fp"],
        false_negatives=agg["fn"],
        precision=agg["precision"],
        recall=agg["recall"],
        scan_ms_p50=agg["scan_ms_p50"],
        scan_ms_p99=agg["scan_ms_p99"],
        baseline_attempt_id=baseline.attempt_id,
        score_delta_cases=agg["cases_passed"] - baseline.cases_passed,
        score_delta_latency_ms_p50=agg["scan_ms_p50"] - baseline.scan_ms_p50,
        decision=decision,
        crash_stage=crash_stage,
        crash_excerpt=crash_excerpt,
        tokens_in=0, tokens_out=0, cost_usd=0.0,
        wall_clock_s=wall_s,
    )
    ex.write_record(journal, exp)

    if decision == "keep":
        _relink_current(inc_dir, f"{attempt_id}.py")

    print(v.emit_summary(agg, attempt_id, decision))
    return exp


# ---------------- synth-repair (validate → synth → repair, in one call) ----------------


def synth_repair(
    incident_id: str,
    skill_path: str,
    hypothesis: str,
    hypothesis_kind: str,
    eval_dir: str = "eval",
    detectors_root: str = "detectors",
    policy_dir: str = "policies/active",
    live: bool = False,
    policy_version: str = "p-bootstrap-1",
    pipeline_version: str = "pipeline-bootstrap-1",
) -> Optional[ex.Experiment]:
    """validate(current) → synth(report+skill+policy) → repair(candidate).

    With ``live=False`` (default), the synth call is a dry-run: the prompt
    is assembled and printed, no LLM is called, and no repair attempt is
    written. With ``live=True``, the LLM is called, the candidate is
    written, and the standard ``repair()`` flow executes.
    """
    inc_dir = os.path.join(detectors_root, incident_id)
    current = os.path.join(inc_dir, "current.py")
    if not os.path.exists(current):
        raise SystemExit(f"no current.py at {current}; run init-incident first")

    # 1. Validate the current detector and write a report JSON.
    parent_source = os.path.realpath(current)
    report_path = tempfile.mkstemp(prefix="synth_repair_report_", suffix=".json")[1]
    # Run validate.py as a subprocess so it writes the report JSON in
    # exactly the shape synth.py expects.
    rc = os.spawnvp(os.P_WAIT, sys.executable, [
        sys.executable, "-m", "autoextdetector.validate",
        "--detector", parent_source,
        "--eval-dir", eval_dir,
        "--incident", incident_id,
        "--report-json", report_path,
    ])
    # validate exits non-zero when cases fail — that's expected here
    # (we're about to repair). Only abort on crash-level exits.
    if rc not in (0, 1):
        raise SystemExit(f"validate subprocess exited {rc}")

    # 2. Synth the candidate (dry-run by default, live with --synth-live).
    candidate_path = tempfile.mkstemp(prefix="synth_repair_cand_", suffix=".py")[1]
    syn.synth(
        mode="repair",
        policy_dir=policy_dir,
        skill_path=skill_path,
        incident_id=incident_id,
        parent_source=parent_source,
        report_json=report_path,
        hypothesis_kind=hypothesis_kind,
        hypothesis=hypothesis,
        out_path=candidate_path,
        dry_run=not live,
        api_key=os.environ.get("ANTHROPIC_API_KEY"),
    )
    if not live:
        print(f"\ndry-run only — pass --synth-live to call the LLM and "
              f"continue with repair.\nreport: {report_path}")
        return None

    # 3. Standard repair flow with the synthesized candidate.
    return repair(
        candidate_src=candidate_path,
        incident_id=incident_id,
        hypothesis=hypothesis,
        hypothesis_kind=hypothesis_kind,
        eval_dir=eval_dir,
        detectors_root=detectors_root,
        policy_version=policy_version,
        pipeline_version=pipeline_version,
    )


# ---------------- CLI ----------------


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector.driver")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init-incident", help="convert a flat detector to the snapshot layout")
    s.add_argument("--detector", required=True)
    s.add_argument("--incident", required=True)
    s.add_argument("--eval-dir", default="eval")
    s.add_argument("--detectors-root", default="detectors")
    s.add_argument("--policy-version", default="p-bootstrap-1")
    s.add_argument("--pipeline-version", default="pipeline-bootstrap-1")

    s = sub.add_parser("repair", help="run one repair attempt")
    s.add_argument("--candidate", required=True, help="path to candidate .py")
    s.add_argument("--incident", required=True)
    s.add_argument("--hypothesis", required=True)
    s.add_argument("--hypothesis-kind", required=True,
                   choices=["add-signal", "tighten-signal", "loosen-signal",
                            "fix-crash", "simplify", "latency"])
    s.add_argument("--eval-dir", default="eval")
    s.add_argument("--detectors-root", default="detectors")
    s.add_argument("--policy-version", default="p-bootstrap-1")
    s.add_argument("--pipeline-version", default="pipeline-bootstrap-1")

    s = sub.add_parser("synth-repair", help="validate→synth→repair in one call")
    s.add_argument("--incident", required=True)
    s.add_argument("--skill", required=True)
    s.add_argument("--hypothesis", required=True)
    s.add_argument("--hypothesis-kind", required=True,
                   choices=["add-signal", "tighten-signal", "loosen-signal",
                            "fix-crash", "simplify", "latency"])
    s.add_argument("--eval-dir", default="eval")
    s.add_argument("--detectors-root", default="detectors")
    s.add_argument("--policy-dir", default="policies/active")
    s.add_argument("--synth-live", action="store_true",
                   help="actually call the LLM (default is dry-run)")
    s.add_argument("--policy-version", default="p-bootstrap-1")
    s.add_argument("--pipeline-version", default="pipeline-bootstrap-1")

    args = p.parse_args(argv)
    if args.cmd == "init-incident":
        init_incident(args.detector, args.incident,
                      eval_dir=args.eval_dir,
                      detectors_root=args.detectors_root,
                      policy_version=args.policy_version,
                      pipeline_version=args.pipeline_version)
        return 0
    if args.cmd == "repair":
        repair(args.candidate, args.incident,
               args.hypothesis, args.hypothesis_kind,
               eval_dir=args.eval_dir,
               detectors_root=args.detectors_root,
               policy_version=args.policy_version,
               pipeline_version=args.pipeline_version)
        return 0
    if args.cmd == "synth-repair":
        synth_repair(
            incident_id=args.incident, skill_path=args.skill,
            hypothesis=args.hypothesis, hypothesis_kind=args.hypothesis_kind,
            eval_dir=args.eval_dir, detectors_root=args.detectors_root,
            policy_dir=args.policy_dir, live=args.synth_live,
            policy_version=args.policy_version,
            pipeline_version=args.pipeline_version,
        )
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
