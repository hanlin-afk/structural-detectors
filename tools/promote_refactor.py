"""Promote a behavior-neutral detector refactor as a proper snapshot.

The driver's ``repair`` runs the Pareto ``decide()`` rule, which discards
any change that doesn't *improve* cases/latency/LOC — correct for
detection-logic iterations, wrong for a mechanical infra refactor we want
to keep even though behavior is unchanged. This helper mirrors the
driver's snapshot/journal/relink bookkeeping (so the journal schema and
the source_sha256 immutability invariant stay intact) but force-decides
``keep`` *after* hard-guarding that the candidate (a) compiles, (b) stays
clean on the eval corpus, and (c) passes no fewer cases than the current
baseline. If any guard fails, nothing is relinked and a nonzero exit is
returned.

Usage:
    PYTHONPATH=src python3 tools/promote_refactor.py \\
        --incident NPM-PKG-POSTINSTALL-EXFIL \\
        --candidate /tmp/cand_NPM.py \\
        --eval-dir eval \\
        --hypothesis "route file reads through shared autoextdetector.scanio"
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import time

from autoextdetector import experiment as ex
from autoextdetector import validate as v
from autoextdetector import driver


def promote(incident: str, candidate: str, eval_dir: str, hypothesis: str,
            detectors_root: str = "detectors") -> int:
    inc_dir = os.path.join(detectors_root, incident)
    journal = os.path.join(inc_dir, "journal.jsonl")
    records = ex.read_records(journal)
    if not records:
        print(f"FAIL {incident}: no journal at {journal}")
        return 2
    baseline = ex.baseline_record(journal)
    parent = records[-1]

    compile_err = driver._compile_gate(candidate)
    if compile_err:
        print(f"FAIL {incident}: candidate {compile_err}")
        return 2

    attempt_id = driver._utc_compact()
    snap = os.path.join(inc_dir, f"{attempt_id}.py")
    shutil.copy(candidate, snap)

    t0 = time.perf_counter()
    results, agg = v.validate(snap, eval_dir, incident)
    wall_s = time.perf_counter() - t0

    crashed = [r for r in results if r.crash_stage]
    clean = agg["cases_passed"] == agg["cases_total"]
    no_drop = agg["cases_passed"] >= parent["cases_passed"]

    if crashed or not clean or not no_drop:
        os.unlink(snap)  # do not leave an unreferenced snapshot
        print(f"FAIL {incident}: guard failed "
              f"(crashed={len(crashed)} clean={clean} "
              f"cases={agg['cases_passed']}/{agg['cases_total']} "
              f"parent={parent['cases_passed']}) — not promoted")
        if crashed:
            print("   crash:", crashed[0].case_id, crashed[0].crash_stage)
        return 1

    exp = ex.Experiment(
        incident_id=incident,
        attempt_id=attempt_id,
        parent_attempt_id=parent["attempt_id"],
        iteration_idx=len(records),
        policy_version=parent["policy_version"],
        pipeline_version=parent["pipeline_version"],
        hypothesis=hypothesis,
        hypothesis_kind="refactor-no-op",
        source_path=snap,
        source_sha256=driver._sha256_file(snap),
        diff_vs_parent=driver._diff(parent["source_path"], snap),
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
        baseline_attempt_id=baseline.attempt_id if baseline else attempt_id,
        score_delta_cases=agg["cases_passed"] - (baseline.cases_passed if baseline else 0),
        score_delta_latency_ms_p50=agg["scan_ms_p50"] - (baseline.scan_ms_p50 if baseline else 0.0),
        decision="keep",
        crash_stage="none",
        crash_excerpt=None,
        tokens_in=0, tokens_out=0, cost_usd=0.0,
        wall_clock_s=wall_s,
        notes=["behavior-neutral refactor; force-kept after clean-and-no-drop "
               "guard (Pareto decide() is for detection-logic gains only)"],
    )
    ex.write_record(journal, exp)
    driver._relink_current(inc_dir, f"{attempt_id}.py")
    print(f"KEEP {incident}: cases={agg['cases_passed']}/{agg['cases_total']} "
          f"p50={agg['scan_ms_p50']:.2f}ms loc={agg['loc']} -> {attempt_id}.py")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--incident", required=True)
    p.add_argument("--candidate", required=True)
    p.add_argument("--eval-dir", default="eval")
    p.add_argument("--hypothesis", required=True)
    args = p.parse_args(argv)
    return promote(args.incident, args.candidate, args.eval_dir, args.hypothesis)


if __name__ == "__main__":
    sys.exit(main())
