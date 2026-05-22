"""Synth stage — host-owned. Assembles the policy + skill + (for repair)
parent source + failing-case context, calls Claude, extracts the fenced
Python block, writes a candidate detector to disk, returns the path.

Boundary discipline (from `experiment-record.md` §3 and `program.md` §4):

- Only **failing** cases from the prior validate run are passed to the
  LLM. Passing cases — and especially their expected verdicts — are held
  out to prevent answer-key memorization.
- The held-out eval-holdout/ corpus is never read by this module.
- The policy is loaded read-only and never mutated.

Stdlib-only on purpose: detectors/runners must not import network libs
(the runner's deny-list), and the synth stage runs in the same Python
environment, so keeping the host on stdlib avoids dependency drift.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Optional

ANTHROPIC_API = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def _load_policy(policy_dir: str) -> tuple[str, dict]:
    system = _read(os.path.join(policy_dir, "synth_system.md"))
    with open(os.path.join(policy_dir, "meta.json")) as f:
        meta = json.load(f)
    return system, meta


def _filter_failing(report: dict) -> list[dict]:
    """Return only failing cases, stripped of fields the LLM doesn't need."""
    out: list[dict] = []
    for r in report.get("results", []):
        if r.get("pass_"):
            continue
        out.append({
            "case_id": r["case_id"],
            "expected_risk": r["expected_risk"],
            "actual_risk": r["actual_risk"],
            "actual_rule": r["actual_rule"],
            "crash_stage": r.get("crash_stage", ""),
        })
    return out


def _build_baseline_messages(skill_path: str, incident_id: str) -> list[dict]:
    user = (
        f"## Playbook skill\n\n```markdown\n{_read(skill_path)}\n```\n\n"
        f"## Task\n\n"
        f"Produce the BASELINE detector module for incident `{incident_id}`. "
        f"This is iteration 0 — there is no parent source and no failure "
        f"context. Use the skill's §2 signals to author a complete "
        f"detector per §3 of the skill.\n\n"
        f"Hypothesis kind: `add-signal`\n"
        f"Hypothesis: \"Baseline; initial synthesis covering the §2 signal "
        f"set as applicable.\"\n\n"
        f"Emit exactly one ```python fenced block."
    )
    return [{"role": "user", "content": user}]


def _build_repair_messages(skill_path: str, parent_source_path: str,
                           failing_cases: list[dict],
                           hypothesis_kind: str, hypothesis: str) -> list[dict]:
    user = (
        f"## Playbook skill\n\n```markdown\n{_read(skill_path)}\n```\n\n"
        f"## Current detector source (parent attempt)\n\n"
        f"```python\n{_read(parent_source_path)}\n```\n\n"
        f"## Failure context — only the cases the current detector "
        f"mis-classified\n\n"
        f"```json\n{json.dumps(failing_cases, indent=2)}\n```\n\n"
        f"You do NOT see passing cases or their expected verdicts. You "
        f"do NOT see the eval manifest. Operate from the failures above.\n\n"
        f"## Forced hypothesis\n\n"
        f"Kind: `{hypothesis_kind}`\n"
        f"Statement: {hypothesis}\n\n"
        f"Produce a complete repaired detector module per the skill §3 "
        f"contract. Emit exactly one ```python fenced block."
    )
    return [{"role": "user", "content": user}]


_PY_FENCE = re.compile(r"```python\s*\n(.*?)```", re.DOTALL)


def _extract_python(text: str) -> str:
    m = _PY_FENCE.search(text)
    if m is None:
        raise SystemExit(
            "no ```python fenced block in model output; first 400 chars:\n"
            + text[:400]
        )
    return m.group(1)


def _call_anthropic(system: str, messages: list[dict], model: str,
                    max_tokens: int, temperature: Optional[float],
                    api_key: str) -> dict:
    payload: dict = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": messages,
    }
    # ``temperature`` is deprecated on newer Anthropic models (e.g.
    # claude-opus-4-7). Send it only when the policy explicitly specifies it.
    if temperature is not None:
        payload["temperature"] = temperature
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        ANTHROPIC_API, data=body, method="POST",
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": ANTHROPIC_VERSION,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        body = e.read()[:800].decode("utf-8", "replace")
        raise SystemExit(f"anthropic API HTTP {e.code}: {body}")


def synth(*, mode: str, policy_dir: str, skill_path: str, incident_id: str,
          parent_source: Optional[str], report_json: Optional[str],
          hypothesis_kind: Optional[str], hypothesis: Optional[str],
          out_path: str, dry_run: bool,
          api_key: Optional[str]) -> tuple[str, dict]:
    system, meta = _load_policy(policy_dir)

    if mode == "baseline":
        messages = _build_baseline_messages(skill_path, incident_id)
    elif mode == "repair":
        if not (parent_source and report_json and hypothesis_kind and hypothesis):
            raise SystemExit("repair requires --parent-source, --report-json, "
                             "--hypothesis-kind, --hypothesis")
        with open(report_json) as f:
            report = json.load(f)
        failing = _filter_failing(report)
        if not failing:
            print("note: no failing cases in report — nothing to repair", file=sys.stderr)
        messages = _build_repair_messages(
            skill_path, parent_source, failing, hypothesis_kind, hypothesis,
        )
    else:
        raise SystemExit(f"unknown mode: {mode}")

    if dry_run:
        print("=== SYSTEM PROMPT ===\n")
        print(system)
        print("\n=== USER MESSAGE (truncated to 6 KB) ===\n")
        print(messages[0]["content"][:6000])
        if len(messages[0]["content"]) > 6000:
            print(f"\n[... {len(messages[0]['content']) - 6000} more chars ...]")
        print(f"\n=== model={meta['synth_model']} max_tokens={meta['synth_max_tokens']} "
              f"temperature={meta['synth_temperature']} ===")
        return "", {"dry_run": True}

    if not api_key:
        raise SystemExit("ANTHROPIC_API_KEY not set (use --dry-run to skip the call)")

    resp = _call_anthropic(
        system=system, messages=messages,
        model=meta["synth_model"],
        max_tokens=meta["synth_max_tokens"],
        temperature=meta.get("synth_temperature"),
        api_key=api_key,
    )
    text = "".join(b.get("text", "") for b in resp.get("content", [])
                   if b.get("type") == "text")
    source = _extract_python(text)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(source)
    usage = resp.get("usage", {})
    cost_in = usage.get("input_tokens", 0) / 1_000_000 * 15.0   # Opus 4.7 input
    cost_out = usage.get("output_tokens", 0) / 1_000_000 * 75.0  # Opus 4.7 output
    info = {
        "out_path": out_path, "bytes": len(source),
        "input_tokens": usage.get("input_tokens", 0),
        "output_tokens": usage.get("output_tokens", 0),
        "cost_usd": round(cost_in + cost_out, 4),
        "stop_reason": resp.get("stop_reason"),
    }
    print(f"OK wrote {out_path} ({len(source)} bytes) "
          f"tokens={info['input_tokens']}/{info['output_tokens']} "
          f"cost=${info['cost_usd']:.3f} stop={info['stop_reason']}")
    return out_path, info


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector.synth")
    p.add_argument("--mode", required=True, choices=["baseline", "repair"])
    p.add_argument("--policy-dir", default="policies/active")
    p.add_argument("--skill", required=True)
    p.add_argument("--incident", required=True)
    p.add_argument("--parent-source", default=None,
                   help="repair only: parent attempt source path")
    p.add_argument("--report-json", default=None,
                   help="repair only: validate.py --report-json output of the parent")
    p.add_argument("--hypothesis-kind", default=None,
                   choices=["add-signal", "tighten-signal", "loosen-signal",
                            "fix-crash", "simplify", "latency"])
    p.add_argument("--hypothesis", default=None)
    p.add_argument("--out", default="/tmp/synth_candidate.py")
    p.add_argument("--dry-run", action="store_true",
                   help="assemble and print the prompt, do not call the LLM")
    p.add_argument("--live", action="store_true",
                   help="actually call the LLM (default is dry-run)")
    args = p.parse_args(argv)
    dry = args.dry_run or not args.live
    synth(
        mode=args.mode, policy_dir=args.policy_dir, skill_path=args.skill,
        incident_id=args.incident, parent_source=args.parent_source,
        report_json=args.report_json,
        hypothesis_kind=args.hypothesis_kind, hypothesis=args.hypothesis,
        out_path=args.out, dry_run=dry,
        api_key=os.environ.get("ANTHROPIC_API_KEY"),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
