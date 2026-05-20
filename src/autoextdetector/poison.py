"""Host-owned poison checker for L3 policies.

Reads a held-out eval corpus (``eval-holdout/``) and a policy directory
(``policies/<version>/``) and rejects the policy if any file in it
contains a substring that's distinctive to the held-out set:

- Case ids (folder names under ``eval-holdout/cases/``).
- ``rule_hint`` strings from each ``expected.json``.
- ``note`` strings if long enough to be distinctive.

These are giveaway strings. They have no legitimate reason to appear in
a synth/repair prompt and any occurrence is treated as training-data
leakage — the policy is rejected before any synth call is made.

What this **does not** check:

- The raw bytes of the held-out case ``input/`` files. Those can contain
  generic strings (e.g. ``ghp_abcdef...``) that legitimately appear in
  detectors. Matching on input bytes would produce false positives.
- The expected ``verdict`` field (``MALICIOUS`` / ``BENIGN``). Those
  appear unavoidably in any policy that talks about detection.

The checker is intentionally narrow: it catches the obviously-distinctive
strings that signal "this policy memorized the answer key," and leaves
everything else to human review and to the unexplained-jump detector
(``program.md`` §4).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from dataclasses import dataclass


_MIN_NOTE_LEN = 24  # only flag long notes — short ones risk false positives


@dataclass(frozen=True)
class Violation:
    policy_file: str
    substring: str
    leak_source: str
    kind: str   # "case_id" | "rule_hint" | "note"


def collect_forbidden(holdout_dir: str) -> list[tuple[str, str, str]]:
    """Return list of (substring, source_path, kind) to scan for.

    Walks every ``manifest.json`` found anywhere under ``holdout_dir``,
    so a per-incident sub-layout (``eval-holdout/<incident>/manifest.json``)
    is collected as a union without needing per-incident config.
    """
    forbidden: list[tuple[str, str, str]] = []
    for dirpath, _, files in os.walk(holdout_dir):
        if "manifest.json" not in files:
            continue
        manifest_path = os.path.join(dirpath, "manifest.json")
        try:
            with open(manifest_path) as f:
                manifest = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        for case_id in manifest.get("cases", []):
            forbidden.append((case_id, manifest_path, "case_id"))
            expected_path = os.path.join(dirpath, "cases", case_id, "expected.json")
            if not os.path.isfile(expected_path):
                continue
            try:
                with open(expected_path) as f:
                    expected = json.load(f)
            except (OSError, json.JSONDecodeError):
                continue
            rh = expected.get("rule_hint")
            if rh and isinstance(rh, str) and len(rh) >= 12:
                forbidden.append((rh, expected_path, "rule_hint"))
            note = expected.get("note")
            if note and isinstance(note, str) and len(note) >= _MIN_NOTE_LEN:
                sentence = note.split(".", 1)[0].strip()
                if len(sentence) >= _MIN_NOTE_LEN:
                    forbidden.append((sentence, expected_path, "note"))
    return forbidden


def check_policy(policy_dir: str, holdout_dir: str) -> list[Violation]:
    forbidden = collect_forbidden(holdout_dir)
    violations: list[Violation] = []
    for dirpath, _, files in os.walk(policy_dir):
        for name in files:
            full = os.path.join(dirpath, name)
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except OSError:
                continue
            for sub, src, kind in forbidden:
                if sub in content:
                    violations.append(Violation(
                        policy_file=full, substring=sub,
                        leak_source=src, kind=kind,
                    ))
    return violations


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector.poison")
    p.add_argument("--policy", required=True, help="path to policies/<version>/")
    p.add_argument("--holdout", default="eval-holdout",
                   help="path to held-out eval corpus")
    p.add_argument("--report-json", default=None)
    p.add_argument("--quiet", action="store_true")
    args = p.parse_args(argv)

    if not os.path.isdir(args.policy):
        print(f"ERROR policy directory not found: {args.policy}", file=sys.stderr)
        return 2
    if not os.path.isdir(args.holdout):
        print(f"ERROR holdout directory not found: {args.holdout}", file=sys.stderr)
        return 2

    violations = check_policy(args.policy, args.holdout)

    if violations:
        if not args.quiet:
            print(f"POISON {len(violations)} violation(s) in {args.policy}")
            for v in violations:
                print(f"  {v.kind:10s} '{v.substring}' "
                      f"in {v.policy_file} (leaked from {v.leak_source})")
        else:
            print(f"POISON violations={len(violations)} policy={args.policy}")
    else:
        if not args.quiet:
            print(f"CLEAN no violations in {args.policy}")
        else:
            print(f"CLEAN policy={args.policy}")

    if args.report_json:
        with open(args.report_json, "w") as f:
            json.dump({
                "policy": args.policy, "holdout": args.holdout,
                "violations": [dataclasses.asdict(v) for v in violations],
            }, f, indent=2)

    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
