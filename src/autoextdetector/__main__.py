"""``python -m autoextdetector scan-host`` — enumerate installed extensions
across every known surface and run the loaded detectors against each.

Emits one ``HIT ...`` line per non-BENIGN verdict and one ``SUMMARY ...``
line at the end (the shape the outer driver greps; see ``docs/program.md``
§9). Everything richer goes to ``--report-json`` if requested.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import time
from typing import Callable

from autoextdetector.surfaces import Installation, enumerate_all
from autoextdetector.verdict import Risk, Verdict

Scanner = Callable[[str], Verdict]


def _load_detectors(detectors_dir: str) -> list[tuple[str, Scanner]]:
    """Load the L1-blessed ``current.py`` from each incident snapshot dir.

    Walks ``<detectors_dir>/<incident>/current.py`` symlinks. Flat ``.py``
    files at the top level of ``detectors/`` are baseline *seeds* (input
    to ``driver init-incident``), not L1-blessed detectors, and are
    intentionally skipped — using them would mean operator-side scans
    run against a stale, pre-loop version of the detector.
    """
    out: list[tuple[str, Scanner]] = []
    if not os.path.isdir(detectors_dir):
        return out
    for entry in sorted(os.listdir(detectors_dir)):
        sub = os.path.join(detectors_dir, entry)
        if not os.path.isdir(sub):
            continue
        current = os.path.join(sub, "current.py")
        if not os.path.isfile(current):
            continue
        resolved = os.path.realpath(current)
        spec = importlib.util.spec_from_file_location(entry, resolved)
        if spec is None or spec.loader is None:
            continue
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        scan = getattr(mod, "scan", None)
        incident = getattr(mod, "INCIDENT_ID", entry)
        if callable(scan):
            out.append((incident, scan))
    return out


def scan_host(detectors_dir: str, report_json: str | None,
              quiet: bool = False) -> int:
    detectors = _load_detectors(detectors_dir)
    if not detectors:
        print("ERROR no detectors loaded from", detectors_dir, file=sys.stderr)
        return 2

    installs = enumerate_all()

    # Header: how many installs per surface, and which detectors are loaded.
    by_surface: dict[str, int] = {}
    for inst in installs:
        by_surface[inst.surface] = by_surface.get(inst.surface, 0) + 1
    if not quiet:
        det_ids = ", ".join(incident for incident, _ in detectors)
        print(f"SCAN-HEADER installs={len(installs)} detectors=[{det_ids}]")
        for surface, n in sorted(by_surface.items()):
            print(f"  surface={surface:24s} count={n}")

    t0 = time.perf_counter()
    hits: list[dict] = []
    bench: list[float] = []

    for inst in installs:
        if not quiet:
            print(
                f"SCAN surface={inst.surface} ext={inst.ext_id} "
                f"version={inst.version} path={inst.path}",
                flush=True,
            )
        for incident, scan in detectors:
            s0 = time.perf_counter()
            v = scan(inst.path)
            ms = (time.perf_counter() - s0) * 1000.0
            bench.append(ms)
            if v.risk == Risk.MALICIOUS:
                print(
                    f"  HIT incident={incident} rule={v.rule} "
                    f"surface={inst.surface} ext={inst.ext_id} "
                    f"version={inst.version} path={inst.path}",
                    flush=True,
                )
                hits.append({
                    "incident": incident,
                    "surface": inst.surface,
                    "ext_id": inst.ext_id,
                    "version": inst.version,
                    "path": inst.path,
                    "verdict": v.to_dict(),
                    "scan_ms": ms,
                })

    total_ms = (time.perf_counter() - t0) * 1000.0
    bench.sort()
    p50 = bench[len(bench)//2] if bench else 0.0
    p99 = bench[int(len(bench)*0.99)] if bench else 0.0
    print(
        f"SUMMARY installs={len(installs)} detectors={len(detectors)} "
        f"hits={len(hits)} scan_ms_p50={p50:.1f} scan_ms_p99={p99:.1f} "
        f"wall_ms={total_ms:.0f} status={'flagged' if hits else 'clean'}"
    )

    if report_json:
        with open(report_json, "w") as f:
            json.dump({
                "installs": [vars(i) for i in installs],
                "hits": hits,
                "scan_ms_p50": p50,
                "scan_ms_p99": p99,
                "wall_ms": total_ms,
            }, f, indent=2)

    return 1 if hits else 0


def list_surfaces() -> int:
    by_surface: dict[str, int] = {}
    for inst in enumerate_all():
        by_surface[inst.surface] = by_surface.get(inst.surface, 0) + 1
    for surface, n in sorted(by_surface.items()):
        print(f"{surface:24s} {n} installations")
    if not by_surface:
        print("(no installations found)")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan-host", help="scan every installed extension")
    sp.add_argument("--detectors-dir", default=os.path.join(
        os.path.dirname(__file__), "..", "..", "detectors"))
    sp.add_argument("--report-json", default=None)
    sp.add_argument("--quiet", action="store_true",
                    help="suppress per-install SCAN lines (HITs + SUMMARY only)")

    sub.add_parser("list-surfaces", help="show counts per surface and exit")

    args = p.parse_args(argv)
    if args.cmd == "scan-host":
        return scan_host(os.path.abspath(args.detectors_dir),
                         args.report_json, quiet=args.quiet)
    if args.cmd == "list-surfaces":
        return list_surfaces()
    return 2


if __name__ == "__main__":
    sys.exit(main())
