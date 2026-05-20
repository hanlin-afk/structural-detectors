"""Cross-detector validation (program.md §4 generator/detector-collusion check).

For each loaded detector A, generate its benign + malicious fixtures and
scan them with every other detector B (B != A). The expected behavior:

- B(A.benign)    → BENIGN. Anything else is a false positive across families.
- B(A.malicious) → BENIGN. B's family is different from A's; out-of-scope
  malicious inputs should not trigger B's rules. A MALICIOUS verdict here
  would mean B and A share a signal that's not distinguishing the family.

A perfect cross-validation matrix has every off-diagonal cell BENIGN.
Off-diagonal MALICIOUS hits are surfaced as evidence the detectors are
colluding on a signal that should be specific.

Detectors are loaded via the subprocess sandbox (``_runner.py``), same as
in production validate — keeps the host/guest boundary intact even
during the cross-check.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass


@dataclass
class CrossCell:
    detector: str          # B — the scanner
    sample_origin: str     # A — who generated the fixture
    sample_kind: str       # "benign" | "malicious"
    sample_path: str
    actual_risk: str
    actual_rule: str
    expected_risk: str     # always BENIGN off-diagonal; A's malicious is MALICIOUS
    pass_: bool
    note: str = ""


def _load_module(detector_path: str):
    import importlib.util
    spec = importlib.util.spec_from_file_location("__detector__", detector_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _runner_scan(detector_path: str, sample_path: str) -> dict:
    """Scan a sample with a detector in the sandboxed runner."""
    cmd = [
        sys.executable, "-m", "autoextdetector._runner",
        "--detector", detector_path, "--case-input", sample_path,
    ]
    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    out = cp.stdout.strip().splitlines()
    if not out:
        return {"ok": False, "error": cp.stderr[:400]}
    return json.loads(out[-1])


def cross_validate(detector_paths: list[str]) -> list[CrossCell]:
    # Phase 1: each detector emits its own benign + malicious fixtures.
    fixtures: dict[str, dict[str, str]] = {}  # incident -> {kind: path}
    name_by_path: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="cross_validate_") as tmp:
        for dp in detector_paths:
            mod = _load_module(dp)
            incident = getattr(mod, "INCIDENT_ID", os.path.basename(dp))
            name_by_path[dp] = incident
            sub = os.path.join(tmp, incident)
            os.makedirs(sub, exist_ok=True)
            # We use the file extension the detector's writer expects; both
            # IDE (VSIX) and browser (CRX) detectors write zip files via
            # zipfile, so any extension that the detector's own scan() opens
            # as a zip will work. The detectors' writers use ``.vsix`` and
            # ``.crx`` respectively — both are zip-recognized.
            ext = ".crx" if "BROWSER" in incident else ".vsix"
            b = mod.generate_benign_sample(os.path.join(sub, f"benign{ext}"))
            m = mod.generate_malicious_sample(os.path.join(sub, f"malicious{ext}"))
            fixtures[incident] = {"benign": b, "malicious": m}

        # Phase 2: scan each fixture with every detector. Build the matrix.
        cells: list[CrossCell] = []
        for scanner_path in detector_paths:
            scanner = name_by_path[scanner_path]
            for origin, samples in fixtures.items():
                for kind, sample_path in samples.items():
                    res = _runner_scan(scanner_path, sample_path)
                    if not res.get("ok"):
                        cells.append(CrossCell(
                            detector=scanner, sample_origin=origin,
                            sample_kind=kind, sample_path=sample_path,
                            actual_risk="CRASH",
                            actual_rule=res.get("stage", "?"),
                            expected_risk="?",
                            pass_=False, note=res.get("error", ""),
                        ))
                        continue
                    v = res["verdict"]
                    actual = v["risk"]
                    rule = v["rule"]
                    if scanner == origin:
                        # On-diagonal: scanner is the author of the sample,
                        # expectations are obvious (self-test gate, not the
                        # interesting result).
                        expected = "MALICIOUS" if kind == "malicious" else "BENIGN"
                        note = "on-diagonal (self-test)"
                    else:
                        # Off-diagonal: out-of-scope; should always be BENIGN.
                        expected = "BENIGN"
                        note = ("off-diagonal collusion check — MALICIOUS here "
                                "means the scanner fires on another family's "
                                "fixtures")
                    cells.append(CrossCell(
                        detector=scanner, sample_origin=origin,
                        sample_kind=kind, sample_path=sample_path,
                        actual_risk=actual, actual_rule=rule,
                        expected_risk=expected,
                        pass_=(actual == expected), note=note,
                    ))
        return cells


def print_matrix(cells: list[CrossCell]) -> None:
    detectors = sorted({c.detector for c in cells})
    origins = sorted({c.sample_origin for c in cells})
    by_key = {(c.detector, c.sample_origin, c.sample_kind): c for c in cells}
    print()
    header = f"  {'scanner / fixture':<40s} " + " ".join(
        f"{o[:14]:>14s}({k[:3]})" for o in origins for k in ("benign", "malicious")
    )
    print(header)
    for d in detectors:
        row_cells = []
        for o in origins:
            for k in ("benign", "malicious"):
                c = by_key.get((d, o, k))
                if c is None:
                    row_cells.append(f"{'--':>19s}")
                    continue
                mark = "OK" if c.pass_ else "!!"
                row_cells.append(f"{mark}{c.actual_risk[:9]:>9s}->{c.expected_risk[:6]:<6s}")
        print(f"  {d[:40]:<40s} " + " ".join(row_cells))
    print()
    fails = [c for c in cells if not c.pass_]
    if fails:
        print(f"FAIL {len(fails)} cell(s) off-expected:")
        for c in fails:
            print(f"  scanner={c.detector} origin={c.sample_origin} kind={c.sample_kind} "
                  f"expected={c.expected_risk} actual={c.actual_risk} rule={c.actual_rule}")
    else:
        print("PASS no cross-family collusion detected")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cross_validate")
    p.add_argument("detector", nargs="+",
                   help="paths to detector .py files (use current.py symlinks)")
    p.add_argument("--report-json", default=None)
    args = p.parse_args(argv)
    cells = cross_validate(args.detector)
    print_matrix(cells)
    if args.report_json:
        with open(args.report_json, "w") as f:
            json.dump([vars(c) for c in cells], f, indent=2)
    return 0 if all(c.pass_ for c in cells) else 1


if __name__ == "__main__":
    sys.exit(main())
