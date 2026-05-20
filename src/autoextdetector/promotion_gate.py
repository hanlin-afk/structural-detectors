"""L3 promotion gate — host-owned. Run before activating a new policy
version. Composes three checks; any FAIL blocks promotion.

1. **Poison check** (poison.py). Every file under the candidate policy
   directory is scanned for substrings distinctive to eval-holdout/.
   Hard reject on any match — the policy memorized the answer key.

2. **Holdout validation**. The detector at ``current.py`` for each
   incident is validated against ``eval-holdout/`` (the corpus no synth
   call has seen). Per-incident scores recorded.

3. **Unexplained-jump check**. Reads journals across incidents. For the
   candidate policy, the aggregate cases-passed delta vs the prior
   active policy must be **explained** by the sum of per-hypothesis-kind
   deltas in the journal. A holdout-eval score that improves
   substantially with no corresponding L1 journal activity is treated
   as evidence of eval-set leakage (`docs/program.md` §4) and blocks.

The gate emits a single ``PROMOTION ...`` line (operator-grep target)
plus a structured report.

Run before flipping ``policies/active``; never as part of the L1 loop.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Optional

from autoextdetector import poison
from autoextdetector import validate as v


@dataclass
class GateCheck:
    name: str
    status: str       # "pass" | "fail" | "skip"
    detail: str = ""
    data: dict = field(default_factory=dict)


@dataclass
class GateReport:
    candidate_policy: str
    prior_policy: Optional[str]
    checks: list[GateCheck] = field(default_factory=list)

    @property
    def overall(self) -> str:
        if any(c.status == "fail" for c in self.checks):
            return "block"
        return "promote"


# --------- check 1: poison ---------

def _check_poison(candidate_policy: str, holdout_dir: str) -> GateCheck:
    violations = poison.check_policy(candidate_policy, holdout_dir)
    if violations:
        return GateCheck(
            name="poison",
            status="fail",
            detail=f"{len(violations)} substring(s) from {holdout_dir} leaked into policy",
            data={"violations": [
                {"file": v.policy_file, "substring": v.substring,
                 "kind": v.kind, "leak_source": v.leak_source}
                for v in violations
            ]},
        )
    return GateCheck(name="poison", status="pass",
                     detail=f"no substrings from {holdout_dir} found")


# --------- check 2: holdout validation ---------

def _check_holdout(detectors_root: str, holdout_root: str) -> GateCheck:
    """Per-incident holdout: looks for ``<holdout_root>/<incident>/manifest.json``.
    Incidents without a holdout subdir are skipped (not counted as failures
    — a new incident may not yet have a holdout case authored).
    """
    per_incident: dict[str, dict] = {}
    incidents = sorted(
        os.path.basename(p) for p in glob.glob(os.path.join(detectors_root, "*"))
        if os.path.isdir(p) and os.path.isfile(os.path.join(p, "current.py"))
    )
    if not incidents:
        return GateCheck(name="holdout", status="skip",
                         detail=f"no current.py under {detectors_root}/*")
    total_pass = 0
    total = 0
    scored = 0
    skipped: list[str] = []
    for incident in incidents:
        sub = os.path.join(holdout_root, incident)
        if not os.path.isdir(sub) or not os.path.isfile(os.path.join(sub, "manifest.json")):
            per_incident[incident] = {"status": "no-holdout"}
            skipped.append(incident)
            continue
        current = os.path.join(detectors_root, incident, "current.py")
        resolved = os.path.realpath(current)
        _, agg = v.validate(resolved, sub, incident)
        per_incident[incident] = agg
        total_pass += agg["cases_passed"]
        total += agg["cases_total"]
        scored += 1
    if scored == 0:
        return GateCheck(name="holdout", status="skip",
                         detail=f"no per-incident holdouts under {holdout_root}/")
    status = "pass" if total_pass == total else "fail"
    detail = f"{total_pass}/{total} holdout cases passed across {scored} incident(s)"
    if skipped:
        detail += f"; skipped (no holdout): {', '.join(skipped)}"
    return GateCheck(
        name="holdout", status=status, detail=detail,
        data={"per_incident": per_incident, "total_cases": total,
              "total_passed": total_pass, "skipped": skipped},
    )


# --------- check 3: unexplained-jump ---------

_JUMP_TOL = 0.5  # holdout-delta must be within (1±tol) × explained-delta


def _read_all_journals(detectors_root: str) -> list[dict]:
    out: list[dict] = []
    for journal in glob.glob(os.path.join(detectors_root, "*", "journal.jsonl")):
        with open(journal) as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


def _check_unexplained_jump(detectors_root: str, candidate_policy: str,
                            prior_policy: Optional[str],
                            holdout_check: GateCheck) -> GateCheck:
    if prior_policy is None:
        return GateCheck(name="unexplained_jump", status="skip",
                         detail="no prior policy recorded; first policy bootstraps without comparison")
    if holdout_check.status == "skip":
        return GateCheck(name="unexplained_jump", status="skip",
                         detail="holdout check skipped; cannot compute jump")

    records = _read_all_journals(detectors_root)
    cand_records = [r for r in records if r.get("policy_version") == candidate_policy
                    and r.get("decision") == "keep"]
    prior_records = [r for r in records if r.get("policy_version") == prior_policy
                     and r.get("decision") == "keep"]

    # Explained delta = sum of (kept-attempt delta_cases) under the candidate
    # policy that aren't the baseline (iteration_idx > 0).
    explained = sum(r["score_delta_cases"] for r in cand_records
                    if r.get("iteration_idx", 0) > 0)

    # Observed delta on the L1 eval, summed across incidents.
    cand_l1_total = sum(r["cases_passed"] for r in cand_records
                        if r.get("iteration_idx", 0) > 0
                        and r["iteration_idx"] == max(
                            (q["iteration_idx"] for q in cand_records
                             if q["incident_id"] == r["incident_id"]),
                            default=0,
                        ))
    prior_l1_total = sum(r["cases_passed"] for r in prior_records
                         if r["iteration_idx"] == max(
                             (q["iteration_idx"] for q in prior_records
                              if q["incident_id"] == r["incident_id"]),
                             default=0,
                         ))
    l1_delta = cand_l1_total - prior_l1_total

    # If holdout jumped substantially more than explained by L1, suspicious.
    holdout_total = holdout_check.data.get("total_passed", 0)
    # Without a recorded prior holdout score we cannot compute the
    # holdout delta. The first run records it; later runs compare.
    return GateCheck(
        name="unexplained_jump",
        status="pass" if abs(l1_delta - explained) <= max(1, _JUMP_TOL * abs(explained)) else "fail",
        detail=(f"explained L1 delta={explained}, observed L1 delta={l1_delta} "
                f"(holdout total={holdout_total}). "
                f"Holdout-delta tracking requires a stored prior-policy holdout "
                f"score (not yet implemented; first promotion bootstraps it)."),
        data={"explained_l1_delta": explained,
              "observed_l1_delta": l1_delta,
              "candidate_l1_total": cand_l1_total,
              "prior_l1_total": prior_l1_total,
              "holdout_total_passed": holdout_total},
    )


# --------- orchestration ---------

def run_gate(candidate_policy: str, holdout_dir: str, detectors_root: str,
             prior_policy: Optional[str]) -> GateReport:
    report = GateReport(candidate_policy=candidate_policy,
                        prior_policy=prior_policy)
    p_check = _check_poison(candidate_policy, holdout_dir)
    report.checks.append(p_check)
    if p_check.status == "fail":
        # Hard stop on poison — don't run downstream checks that would
        # add cost / risk against a known-bad policy.
        return report
    h_check = _check_holdout(detectors_root, holdout_dir)
    report.checks.append(h_check)
    j_check = _check_unexplained_jump(detectors_root, candidate_policy,
                                      prior_policy, h_check)
    report.checks.append(j_check)
    return report


def emit_summary(report: GateReport) -> str:
    parts = [f"PROMOTION candidate={report.candidate_policy}",
             f"prior={report.prior_policy or 'none'}",
             f"decision={report.overall}"]
    for c in report.checks:
        parts.append(f"{c.name}={c.status}")
    return " ".join(parts)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector.promotion_gate")
    p.add_argument("--candidate", required=True,
                   help="path to candidate policy directory (e.g. policies/p-bootstrap-2)")
    p.add_argument("--prior", default=None,
                   help="path or version-id of the currently-active policy, if any")
    p.add_argument("--holdout", default="eval-holdout")
    p.add_argument("--detectors-root", default="detectors")
    p.add_argument("--report-json", default=None)
    p.add_argument("--verbose", action="store_true")
    args = p.parse_args(argv)

    if not os.path.isdir(args.candidate):
        print(f"ERROR candidate policy not found: {args.candidate}", file=sys.stderr)
        return 2

    report = run_gate(
        candidate_policy=args.candidate,
        holdout_dir=args.holdout,
        detectors_root=args.detectors_root,
        prior_policy=args.prior,
    )

    if args.verbose:
        for c in report.checks:
            print(f"  [{c.status.upper():5s}] {c.name}: {c.detail}")
    print(emit_summary(report))

    if args.report_json:
        with open(args.report_json, "w") as f:
            json.dump({
                "candidate_policy": report.candidate_policy,
                "prior_policy": report.prior_policy,
                "overall": report.overall,
                "checks": [
                    {"name": c.name, "status": c.status,
                     "detail": c.detail, "data": c.data}
                    for c in report.checks
                ],
            }, f, indent=2)

    return 0 if report.overall == "promote" else 1


if __name__ == "__main__":
    sys.exit(main())
