"""Host-owned validator. Frozen, trusted, immutable.

Runs a detector against the host-owned eval corpus in a subprocess sandbox
(``_runner.py``), grades verdicts against expected.json, and emits one
``SUMMARY ...`` line per ``docs/program.md`` §9. The outer loop driver
greps this line; it never reads report.json.

Boundary rules enforced here:

- The detector under test never sees the eval manifest, case ids, or
  expected verdicts. It only receives ``case_input`` as the path to scan.
- The detector module ships its own ``KNOWN_SAMPLES`` for a self-test
  gate (program.md §3) but those samples are NOT used for scoring.
  Scoring is exclusively from ``eval/cases/``.
- Each scan runs in a fresh subprocess with the import deny-list and
  resource limits installed in ``_runner.py``.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    expected_risk: str
    actual_risk: str
    actual_rule: str
    pass_: bool
    crash_stage: str   # "" | "import-denied" | "scan-crash" | "timeout"
    scan_ms: float     # inner detector scan time, reported by _runner
    subprocess_ms: float  # outer subprocess wall time (includes Python boot)


def manifest_sha256(eval_dir: str) -> str:
    """Hash the manifest + every case file so a corpus drift changes the key."""
    h = hashlib.sha256()
    parts: list[tuple[str, bytes]] = []
    for dirpath, dirnames, files in os.walk(eval_dir):
        dirnames.sort()
        for name in sorted(files):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, eval_dir)
            with open(full, "rb") as f:
                parts.append((rel, f.read()))
    for rel, body in parts:
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(hashlib.sha256(body).digest())
        h.update(b"\x00")
    return h.hexdigest()


def loc(source: str) -> int:
    """Code lines only. Excludes blank lines, comment-only lines, and
    docstrings (module/class/function). Heuristic; stable enough for the
    Pareto tiebreaker."""
    lines = source.splitlines()
    n = sum(1 for l in lines if l.strip() and not l.strip().startswith("#"))
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return n
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if not body or not isinstance(body, list):
            continue
        first = body[0]
        if (isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)):
            start = getattr(first, "lineno", 1)
            end = getattr(first, "end_lineno", None) or start
            n -= (end - start + 1)
    return max(n, 0)


def _run_case(detector_path: str, case_dir: str, timeout_s: int) -> tuple[dict, float]:
    case_input = os.path.join(case_dir, "input")
    cmd = [
        sys.executable, "-m", "autoextdetector._runner",
        "--detector", detector_path,
        "--case-input", case_input,
    ]
    env = dict(os.environ)
    # Strip ambient PYTHONPATH manipulations from the child env beyond what
    # we need to find autoextdetector itself.
    t0 = time.perf_counter()
    try:
        cp = subprocess.run(
            cmd, env=env, capture_output=True, text=True, timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "stage": "timeout", "error": "wall-clock exceeded"}, \
               (time.perf_counter() - t0) * 1000.0
    wall_ms = (time.perf_counter() - t0) * 1000.0
    out = cp.stdout.strip().splitlines()
    if not out:
        return {"ok": False, "stage": "no-output",
                "error": cp.stderr.strip()[:400] or "no stdout"}, wall_ms
    try:
        return json.loads(out[-1]), wall_ms
    except json.JSONDecodeError:
        return {"ok": False, "stage": "bad-json",
                "error": out[-1][:400]}, wall_ms


def validate(
    detector_path: str,
    eval_dir: str,
    incident_id: str | None,
    timeout_s: int = 30,
) -> tuple[list[CaseResult], dict]:
    detector_path = os.path.abspath(detector_path)
    manifest_path = os.path.join(eval_dir, "manifest.json")
    with open(manifest_path) as f:
        manifest = json.load(f)

    results: list[CaseResult] = []
    for case_id in manifest["cases"]:
        case_dir = os.path.join(eval_dir, "cases", case_id)
        expected_path = os.path.join(case_dir, "expected.json")
        with open(expected_path) as f:
            expected = json.load(f)
        expected_risk = expected["verdict"]

        # Incident scoping: a case may declare ``incident_id`` to mark it
        # as relevant to a single detector. When the caller passes
        # ``--incident X``, skip cases tagged with a different incident.
        # Untagged cases (no ``incident_id`` field) are universal and run
        # against every detector — that's the right default for the
        # benign-shaped cases every detector should pass.
        case_incident = expected.get("incident_id")
        if incident_id and case_incident and case_incident != incident_id:
            continue

        payload, subprocess_ms = _run_case(detector_path, case_dir, timeout_s)
        # Prefer the runner's inner scan time. Subprocess wall is dominated
        # by ~25ms Python boot and would mask actual scan-cost deltas under
        # the Pareto accept rule.
        scan_ms = float(payload.get("wall_ms", subprocess_ms))
        if not payload.get("ok"):
            results.append(CaseResult(
                case_id=case_id, expected_risk=expected_risk,
                actual_risk="CRASH", actual_rule="",
                pass_=False, crash_stage=payload.get("stage", "?"),
                scan_ms=scan_ms, subprocess_ms=subprocess_ms,
            ))
            continue
        v = payload["verdict"]
        actual_risk = v["risk"]
        actual_rule = v["rule"]
        results.append(CaseResult(
            case_id=case_id, expected_risk=expected_risk,
            actual_risk=actual_risk, actual_rule=actual_rule,
            pass_=(actual_risk == expected_risk),
            crash_stage="", scan_ms=scan_ms, subprocess_ms=subprocess_ms,
        ))

    # Aggregate. Precision/recall computed treating MALICIOUS as the
    # positive class.
    tp = sum(1 for r in results if r.actual_risk == "MALICIOUS" and r.expected_risk == "MALICIOUS")
    fp = sum(1 for r in results if r.actual_risk == "MALICIOUS" and r.expected_risk != "MALICIOUS")
    fn = sum(1 for r in results if r.actual_risk != "MALICIOUS" and r.expected_risk == "MALICIOUS")
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    passed = sum(1 for r in results if r.pass_)

    walls = sorted(r.scan_ms for r in results)
    p50 = walls[len(walls) // 2] if walls else 0.0
    p99 = walls[int(len(walls) * 0.99)] if walls else 0.0

    with open(detector_path) as f:
        source = f.read()
    detector_loc = loc(source)

    agg = {
        "incident": incident_id or "?",
        "manifest_sha256": manifest_sha256(eval_dir),
        "cases_total": len(results),
        "cases_passed": passed,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "scan_ms_p50": p50,
        "scan_ms_p99": p99,
        "loc": detector_loc,
    }
    return results, agg


def emit_summary(agg: dict, attempt_id: str, status: str, cost_usd: float = 0.0) -> str:
    return (
        f"SUMMARY incident={agg['incident']} attempt={attempt_id} "
        f"cases={agg['cases_passed']}/{agg['cases_total']} "
        f"fp={agg['fp']} fn={agg['fn']} "
        f"precision={agg['precision']:.3f} recall={agg['recall']:.3f} "
        f"scan_ms_p50={agg['scan_ms_p50']:.1f} scan_ms_p99={agg['scan_ms_p99']:.1f} "
        f"loc={agg['loc']} cost_usd={cost_usd:.2f} status={status}"
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector.validate")
    p.add_argument("--detector", required=True)
    p.add_argument("--eval-dir", default="eval")
    p.add_argument("--incident", default=None)
    p.add_argument("--attempt-id", default=time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    p.add_argument("--report-json", default=None)
    p.add_argument("--verbose", action="store_true")
    args = p.parse_args(argv)

    results, agg = validate(args.detector, args.eval_dir, args.incident)

    if args.verbose:
        for r in results:
            mark = "PASS" if r.pass_ else "FAIL"
            extra = f" crash={r.crash_stage}" if r.crash_stage else f" rule={r.actual_rule}"
            print(f"  {mark} {r.case_id:40s} expected={r.expected_risk} "
                  f"actual={r.actual_risk}{extra} (scan {r.scan_ms:.2f}ms / "
                  f"proc {r.subprocess_ms:.0f}ms)")

    # The validator only reports whether scoring completed cleanly. The
    # outer-loop driver decides keep/discard by comparing to a fixed
    # baseline (experiment-record.md §4). Standalone status:
    #   crash — any case crashed in the runner
    #   fail  — some cases mis-predicted but no crashes
    #   clean — all cases passed
    if any(r.crash_stage for r in results):
        status = "crash"
    elif agg["cases_passed"] == agg["cases_total"]:
        status = "clean"
    else:
        status = "fail"
    print(emit_summary(agg, args.attempt_id, status))

    if args.report_json:
        with open(args.report_json, "w") as f:
            json.dump({
                "agg": agg,
                "attempt_id": args.attempt_id,
                "status": status,
                "results": [vars(r) for r in results],
            }, f, indent=2)

    return 0 if status == "keep" else 1


if __name__ == "__main__":
    sys.exit(main())
