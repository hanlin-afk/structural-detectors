"""Preflight gate (program.md §8). Run before any L1 sequence to fail
fast on misconfigured environments rather than waste an overnight run.

Checks (in order, stop on first hard failure):

1. **`autoextdetector.verdict` imports cleanly** in this interpreter.
   If this fails, every subprocess-sandboxed detector will fail to load.
2. **The skill file the operator named exists and parses** (YAML
   frontmatter loads; §3 detector-contract section is present).
3. **`eval/manifest.json` matches the on-disk corpus** (every listed
   case has an `input/` directory and an `expected.json`).
4. **Policy directory** exists and its `meta.json` parses.
5. **API key reachable** (presence check only — no actual API call;
   pinging the model would cost money and add network dependency).
6. **A dry-run baseline canary**: load the named canary detector and
   run it against the eval set, expect the recorded baseline score.
   This is the catch-all — it covers misconfigured PYTHONPATH, missing
   stdlib modules in the runner, eval-manifest-hash mismatches, etc.

Exit codes (per program.md §8):
- 0 = all checks passed
- 2 = config error (skill missing, eval drift, policy broken)
- 3 = infra error (interpreter, dependency, key)
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from dataclasses import dataclass
from typing import Optional

from autoextdetector import validate as v


@dataclass
class Check:
    name: str
    status: str   # "pass" | "fail" | "skip"
    detail: str
    fatal_kind: str = "config"   # "config" | "infra" — exit code mapping


def _check_verdict_import() -> Check:
    try:
        m = importlib.import_module("autoextdetector.verdict")
        if not (hasattr(m, "Verdict") and hasattr(m, "Risk")):
            return Check("verdict-import", "fail",
                         "module loaded but missing Verdict/Risk symbols",
                         fatal_kind="infra")
        return Check("verdict-import", "pass",
                     "autoextdetector.verdict OK")
    except Exception as e:  # noqa: BLE001
        return Check("verdict-import", "fail",
                     f"{type(e).__name__}: {e}", fatal_kind="infra")


def _check_skill(skill_path: str) -> Check:
    if not os.path.isfile(skill_path):
        return Check("skill-exists", "fail",
                     f"{skill_path} not found", fatal_kind="config")
    with open(skill_path, "r", encoding="utf-8") as f:
        body = f.read()
    if not body.startswith("---"):
        return Check("skill-frontmatter", "fail",
                     "skill must begin with YAML frontmatter (---)",
                     fatal_kind="config")
    # Tolerant match: any §3 heading containing "etector contract"
    # (covers "Detector contract" / "detector contract" / "The detector contract").
    has_contract = any(
        line.startswith("## 3") and "etector contract" in line.lower()
        for line in body.splitlines()
    )
    if not has_contract:
        return Check("skill-contract", "fail",
                     "skill missing §3 'Detector contract' section",
                     fatal_kind="config")
    return Check("skill-exists", "pass", f"{skill_path} loads + has §3")


def _check_eval(eval_dir: str) -> Check:
    manifest_path = os.path.join(eval_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        return Check("eval-manifest", "fail",
                     f"{manifest_path} not found", fatal_kind="config")
    try:
        with open(manifest_path) as f:
            manifest = json.load(f)
    except json.JSONDecodeError as e:
        return Check("eval-manifest", "fail",
                     f"manifest parse error: {e}", fatal_kind="config")
    missing: list[str] = []
    for case_id in manifest.get("cases", []):
        case_dir = os.path.join(eval_dir, "cases", case_id)
        if not os.path.isdir(os.path.join(case_dir, "input")):
            missing.append(f"{case_id} (no input/)")
            continue
        if not os.path.isfile(os.path.join(case_dir, "expected.json")):
            missing.append(f"{case_id} (no expected.json)")
    if missing:
        return Check("eval-manifest", "fail",
                     f"{len(missing)} case(s) referenced but missing: " +
                     ", ".join(missing[:5]) + ("..." if len(missing) > 5 else ""),
                     fatal_kind="config")
    return Check("eval-manifest", "pass",
                 f"{len(manifest.get('cases', []))} case(s), all on disk")


def _check_policy(policy_dir: str) -> Check:
    if not os.path.isdir(policy_dir):
        return Check("policy-dir", "fail",
                     f"{policy_dir} not found", fatal_kind="config")
    meta = os.path.join(policy_dir, "meta.json")
    sys_md = os.path.join(policy_dir, "synth_system.md")
    if not os.path.isfile(meta):
        return Check("policy-dir", "fail", f"{meta} missing",
                     fatal_kind="config")
    if not os.path.isfile(sys_md):
        return Check("policy-dir", "fail", f"{sys_md} missing",
                     fatal_kind="config")
    try:
        with open(meta) as f:
            json.load(f)
    except json.JSONDecodeError as e:
        return Check("policy-meta", "fail",
                     f"meta.json parse error: {e}", fatal_kind="config")
    return Check("policy-dir", "pass",
                 f"{policy_dir} has meta.json + synth_system.md")


def _check_api_key() -> Check:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return Check("api-key", "fail",
                     "ANTHROPIC_API_KEY not set", fatal_kind="infra")
    # Sanity-check shape without a network call.
    if not key.startswith("sk-"):
        return Check("api-key", "fail",
                     "ANTHROPIC_API_KEY present but doesn't look like a key",
                     fatal_kind="infra")
    return Check("api-key", "pass", "ANTHROPIC_API_KEY set")


def _check_canary(canary_detector: str, eval_dir: str,
                  expected_cases_passed: Optional[int]) -> Check:
    if not os.path.isfile(canary_detector):
        return Check("canary", "fail", f"{canary_detector} not found",
                     fatal_kind="config")
    try:
        _, agg = v.validate(canary_detector, eval_dir,
                            incident_id="PREFLIGHT-CANARY")
    except Exception as e:  # noqa: BLE001
        return Check("canary", "fail",
                     f"validate raised: {type(e).__name__}: {e}",
                     fatal_kind="infra")
    if expected_cases_passed is not None and agg["cases_passed"] != expected_cases_passed:
        return Check("canary", "fail",
                     f"canary expected {expected_cases_passed} cases passed, "
                     f"got {agg['cases_passed']}/{agg['cases_total']}",
                     fatal_kind="infra")
    return Check("canary", "pass",
                 f"canary {agg['cases_passed']}/{agg['cases_total']} "
                 f"({agg['scan_ms_p50']:.1f}ms p50)")


def run_preflight(*, skill: str, eval_dir: str, policy_dir: str,
                  canary_detector: Optional[str],
                  canary_expected_pass: Optional[int],
                  require_api_key: bool) -> list[Check]:
    checks: list[Check] = []
    for c in (_check_verdict_import(),
              _check_skill(skill),
              _check_eval(eval_dir),
              _check_policy(policy_dir)):
        checks.append(c)
        if c.status == "fail":
            return checks
    if require_api_key:
        c = _check_api_key()
        checks.append(c)
        if c.status == "fail":
            return checks
    else:
        checks.append(Check("api-key", "skip",
                            "skipped (use --require-api-key for live synth)"))
    if canary_detector:
        c = _check_canary(canary_detector, eval_dir, canary_expected_pass)
        checks.append(c)
    else:
        checks.append(Check("canary", "skip",
                            "skipped (no --canary-detector specified)"))
    return checks


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector.preflight")
    p.add_argument("--skill", required=True)
    p.add_argument("--eval-dir", default="eval")
    p.add_argument("--policy-dir", default="policies/active")
    p.add_argument("--canary-detector", default=None)
    p.add_argument("--canary-expected-pass", type=int, default=None)
    p.add_argument("--require-api-key", action="store_true",
                   help="fail if ANTHROPIC_API_KEY is missing")
    args = p.parse_args(argv)
    checks = run_preflight(
        skill=args.skill, eval_dir=args.eval_dir, policy_dir=args.policy_dir,
        canary_detector=args.canary_detector,
        canary_expected_pass=args.canary_expected_pass,
        require_api_key=args.require_api_key,
    )
    for c in checks:
        print(f"  [{c.status.upper():5s}] {c.name}: {c.detail}")
    failed = [c for c in checks if c.status == "fail"]
    if not failed:
        print("PREFLIGHT ok")
        return 0
    # Exit code per program.md §8: config=2, infra=3
    if any(c.fatal_kind == "infra" for c in failed):
        print(f"PREFLIGHT fail kind=infra checks={len(failed)}")
        return 3
    print(f"PREFLIGHT fail kind=config checks={len(failed)}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
