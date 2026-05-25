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
import re
import sys
import time
from typing import Any, Callable, Optional

from autoextdetector.surfaces import Installation, SurfaceProbe, probe_all
from autoextdetector.tui import TUI, supports_tui
from autoextdetector.verdict import Risk, Verdict

Scanner = Callable[[str], Verdict]
LoadedDetector = tuple[str, Scanner, Optional[set[str]]]


# Per-rule regex set used purely for human-readable HIT triage. The
# *authoritative* match is the detector's; these patterns are only used to
# locate where in the evidence file the rule fired so the operator can
# judge an FP without leaving the terminal.
_RULE_PATTERNS: dict[str, list[re.Pattern[bytes]]] = {
    "eval-or-new-function-in-mv3": [
        re.compile(rb"\beval\s*\("),
        re.compile(rb"\bnew\s+Function\s*\("),
        re.compile(rb"(^|[^.\w])import\s*\("),
    ],
    "cookies-getall-with-external-fetch": [
        re.compile(rb"(chrome|browser)\.cookies\.getAll"),
    ],
    "dnr-rules-from-remote-json": [
        re.compile(rb"declarativeNetRequest\.update(Dynamic|Session)Rules"),
    ],
    "clipboard-read-with-fetch": [
        re.compile(rb"navigator\.clipboard\.readText"),
    ],
    "npx-github-sha-from-activation": [
        re.compile(rb"npx[^\"']{0,80}github:[0-9a-f]{40}"),
    ],
    "error-code-allowlist": [
        re.compile(rb"\bcodes?\s*[:=]\s*\[[^\]]{0,200}\]"),
    ],
}


def _match_preview(rule: str, install_path: str,
                   evidence: dict[str, Any]) -> Optional[dict]:
    """Locate the first match of this rule's signature inside the evidence
    file and return ``{file, line, snippet, total_matches}``. Best-effort —
    returns ``None`` when nothing useful can be shown.
    """
    patterns = _RULE_PATTERNS.get(rule)
    file_name = evidence.get("file") if evidence else None
    if not patterns or not file_name:
        return None
    candidate = os.path.join(install_path, str(file_name))
    if not os.path.isfile(candidate):
        candidate = None
        for root, _, files in os.walk(install_path):
            if file_name in files:
                candidate = os.path.join(root, str(file_name))
                break
        if candidate is None:
            return None
    try:
        with open(candidate, "rb") as f:
            data = f.read(4_000_000)  # 4 MB cap — minified bundles are large
    except OSError:
        return None
    first_pos: Optional[int] = None
    first_match: Optional[bytes] = None
    total = 0
    for p in patterns:
        for m in p.finditer(data):
            total += 1
            if first_pos is None or m.start() < first_pos:
                first_pos, first_match = m.start(), m.group(0)
    if first_pos is None:
        return None
    line_no = data.count(b"\n", 0, first_pos) + 1
    lo = max(0, first_pos - 60)
    hi = min(len(data), first_pos + 80)
    snippet = data[lo:hi].decode("utf-8", "replace")
    snippet = snippet.replace("\n", "\\n").replace("\r", "")
    return {
        "file": candidate,
        "line": line_no,
        "match": (first_match or b"").decode("utf-8", "replace"),
        "snippet": snippet,
        "total_matches": total,
    }


def _load_detectors(detectors_dir: str) -> list[LoadedDetector]:
    """Load the L1-blessed ``current.py`` from each incident snapshot dir.

    Walks ``<detectors_dir>/<incident>/current.py`` symlinks. Flat ``.py``
    files at the top level of ``detectors/`` are baseline *seeds* (input
    to ``driver init-incident``), not L1-blessed detectors, and are
    intentionally skipped — using them would mean operator-side scans
    run against a stale, pre-loop version of the detector.
    """
    out: list[LoadedDetector] = []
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
        applies = getattr(mod, "APPLIES_TO_KINDS", None)  # optional set[str]
        if callable(scan):
            out.append((incident, scan, applies))
    return out


def scan_host(detectors_dir: str, report_json: str | None,
              quiet: bool = False, tui: bool = False) -> int:
    detectors = _load_detectors(detectors_dir)
    if not detectors:
        print("ERROR no detectors loaded from", detectors_dir, file=sys.stderr)
        return 2

    probes = probe_all()
    installs: list[Installation] = []
    # Map each install path -> its surface kind, so the per-detector loop
    # below can skip detectors that don't apply to this kind.
    install_kind: dict[str, str] = {}
    for p in probes:
        for inst in p.installations:
            installs.append(inst)
            install_kind[inst.path] = p.kind

    by_surface: dict[str, int] = {}
    for inst in installs:
        by_surface[inst.surface] = by_surface.get(inst.surface, 0) + 1

    ui: TUI | None = None
    if tui:
        ui = TUI(total=len(installs))
        ui.start([incident for incident, _, _ in detectors], probes)
    elif not quiet:
        det_ids = ", ".join(incident for incident, _, _ in detectors)
        present = sum(1 for p in probes if p.exists)
        print(f"SCAN-HEADER probed={len(probes)} present={present} "
              f"installs={len(installs)} detectors=[{det_ids}]")
        # Present surfaces first (sorted by install count desc), missing last.
        ordered = sorted(probes, key=lambda p: (
            not p.exists,
            -len(p.installations),
            p.kind, p.surface,
        ))
        for p in ordered:
            status = "present" if p.exists else "missing"
            n = len(p.installations)
            print(f"  SURFACE surface={p.surface:18s} kind={p.kind:8s} "
                  f"status={status:7s} installs={n} root={p.root}")

    t0 = time.perf_counter()
    hits: list[dict] = []
    bench: list[float] = []

    try:
        for i, inst in enumerate(installs, start=1):
            if ui is not None:
                ui.on_install(i, inst.surface, inst.ext_id, inst.version)
            elif not quiet:
                print(
                    f"SCAN surface={inst.surface} ext={inst.ext_id} "
                    f"version={inst.version} path={inst.path}",
                    flush=True,
                )
            inst_kind = install_kind.get(inst.path, "")
            for incident, scan, applies in detectors:
                # Surface-kind filter — skip when the detector declares
                # APPLIES_TO_KINDS and the install's kind isn't in the set.
                # Detectors without the attribute run everywhere (legacy).
                if applies is not None and inst_kind not in applies:
                    continue
                s0 = time.perf_counter()
                v = scan(inst.path)
                ms = (time.perf_counter() - s0) * 1000.0
                bench.append(ms)
                if v.risk == Risk.MALICIOUS:
                    preview = _match_preview(v.rule or "", inst.path,
                                             v.evidence or {})
                    if ui is not None:
                        ui.on_hit(incident, v.rule or "", inst.surface,
                                  inst.ext_id, inst.version, inst.path,
                                  evidence=v.evidence or {},
                                  message=v.message or "",
                                  preview=preview)
                    else:
                        print(
                            f"  HIT incident={incident} rule={v.rule} "
                            f"surface={inst.surface} ext={inst.ext_id} "
                            f"version={inst.version} path={inst.path}",
                            flush=True,
                        )
                        if v.evidence:
                            ev = " ".join(f"{k}={v.evidence[k]}"
                                          for k in sorted(v.evidence))
                            print(f"       evidence: {ev}", flush=True)
                        if v.message and v.message != v.rule:
                            print(f"       message:  {v.message}", flush=True)
                        if preview:
                            print(
                                f"       match:    {preview['match']!r} at "
                                f"{os.path.basename(preview['file'])}"
                                f":{preview['line']} "
                                f"({preview['total_matches']} occurrence"
                                f"{'s' if preview['total_matches'] != 1 else ''})",
                                flush=True,
                            )
                            print(f"       context:  ...{preview['snippet']}...",
                                  flush=True)
                    hits.append({
                        "incident": incident,
                        "surface": inst.surface,
                        "ext_id": inst.ext_id,
                        "version": inst.version,
                        "path": inst.path,
                        "verdict": v.to_dict(),
                        "preview": preview,
                        "scan_ms": ms,
                    })
    except KeyboardInterrupt:
        if ui is not None:
            ui.abort()
        raise

    total_ms = (time.perf_counter() - t0) * 1000.0
    bench.sort()
    p50 = bench[len(bench)//2] if bench else 0.0
    p99 = bench[int(len(bench)*0.99)] if bench else 0.0
    if ui is not None:
        ui.finish(p50, p99, total_ms, probes)
    else:
        present = sum(1 for p in probes if p.exists)
        print(
            f"SUMMARY probed={len(probes)} present={present} "
            f"installs={len(installs)} detectors={len(detectors)} "
            f"hits={len(hits)} scan_ms_p50={p50:.1f} scan_ms_p99={p99:.1f} "
            f"wall_ms={total_ms:.0f} status={'flagged' if hits else 'clean'}"
        )

    if report_json:
        with open(report_json, "w") as f:
            json.dump({
                "probes": [{
                    "surface": p.surface, "kind": p.kind, "root": p.root,
                    "exists": p.exists, "installs": len(p.installations),
                } for p in probes],
                "installs": [vars(i) for i in installs],
                "hits": hits,
                "scan_ms_p50": p50,
                "scan_ms_p99": p99,
                "wall_ms": total_ms,
            }, f, indent=2)

    return 1 if hits else 0


def list_surfaces() -> int:
    probes = probe_all()
    ordered = sorted(probes, key=lambda p: (
        not p.exists, -len(p.installations), p.kind, p.surface,
    ))
    for p in ordered:
        status = "present" if p.exists else "missing"
        n = len(p.installations)
        print(f"{p.surface:18s} {p.kind:8s} {status:7s} {n:>3} installs  {p.root}")
    present = sum(1 for p in probes if p.exists)
    print(f"-- probed={len(probes)} present={present} "
          f"installs={sum(len(p.installations) for p in probes)}")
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
    tg = sp.add_mutually_exclusive_group()
    tg.add_argument("--tui", action="store_true",
                    help="force interactive TUI output (default when stdout is a TTY)")
    tg.add_argument("--plain", action="store_true",
                    help="force line-based output (the driver-greppable format)")

    sub.add_parser("list-surfaces", help="show counts per surface and exit")

    args = p.parse_args(argv)
    if args.cmd == "scan-host":
        if args.plain:
            use_tui = False
        elif args.tui:
            use_tui = True
        else:
            use_tui = supports_tui()
        return scan_host(os.path.abspath(args.detectors_dir),
                         args.report_json, quiet=args.quiet, tui=use_tui)
    if args.cmd == "list-surfaces":
        return list_surfaces()
    return 2


if __name__ == "__main__":
    sys.exit(main())
