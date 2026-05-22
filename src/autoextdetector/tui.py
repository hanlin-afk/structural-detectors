"""Minimal ANSI TUI for ``scan-host``.

Zero deps. Renders a header banner, a live progress bar, the current
install being scanned, and a running list of HITs above the progress
region. Falls back to a no-op writer on non-TTY stdout — callers should
keep using the line-based output path in that case (the outer driver
greps ``HIT``/``SUMMARY`` lines; see ``docs/program.md`` §9).
"""

from __future__ import annotations

import os
import shutil
import sys
import time
from dataclasses import dataclass

CSI = "\033["
HIDE_CURSOR = f"{CSI}?25l"
SHOW_CURSOR = f"{CSI}?25h"
CLEAR_LINE = f"{CSI}2K"
RESET = f"{CSI}0m"
BOLD = f"{CSI}1m"
DIM = f"{CSI}2m"
RED = f"{CSI}31m"
GREEN = f"{CSI}32m"
YELLOW = f"{CSI}33m"
CYAN = f"{CSI}36m"


def supports_tui(stream=sys.stdout) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("AUTOEXTDETECTOR_NO_TUI"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _width(default: int = 80) -> int:
    try:
        return max(40, shutil.get_terminal_size((default, 24)).columns)
    except OSError:
        return default


def _truncate(s: str, n: int) -> str:
    if len(s) <= n:
        return s
    if n <= 1:
        return s[:n]
    return s[: n - 1] + "…"


@dataclass
class TUI:
    """Render-state for a single scan-host run.

    Single-line live region. The progress bar — including the current
    install hint — is one line, overwritten in place via ``\\r`` + clear.
    HIT blocks are printed above as proper newline-separated rows; the
    progress line is then re-rendered on the new bottom row.
    """

    total: int
    stream = sys.stdout
    start_ts: float = 0.0
    done: int = 0
    hits: int = 0
    _current: str = ""

    def _w(self, s: str) -> None:
        self.stream.write(s)

    def _flush(self) -> None:
        self.stream.flush()

    def start(self, detectors: list[str], probes: list) -> None:
        self.start_ts = time.perf_counter()
        w = _width()
        bar = "=" * w
        present = [p for p in probes if p.exists]
        missing = [p for p in probes if not p.exists]
        self._w(HIDE_CURSOR)
        self._w(f"{BOLD}{CYAN}{bar}{RESET}\n")
        self._w(f"{BOLD} AutoExtDetector  scan-host{RESET}\n")
        self._w(f"{BOLD}{CYAN}{bar}{RESET}\n")
        det_line = ", ".join(detectors) if detectors else "(none)"
        self._w(f" {DIM}Detectors{RESET} : {det_line}\n")
        self._w(f" {DIM}Probed{RESET}    : {len(probes)} surfaces  "
                f"({GREEN}{len(present)} present{RESET}, "
                f"{DIM}{len(missing)} missing{RESET})\n")
        present_line = "  ".join(
            f"{BOLD}{p.surface}{RESET}({len(p.installations)})"
            for p in present)
        if present:
            self._w(f" {DIM}Present{RESET}   : {present_line}\n")
        self._w(f" {DIM}Installs{RESET}  : {self.total}\n")
        self._w(f"{DIM}{'-' * w}{RESET}\n")
        self._render_progress()
        self._flush()

    def on_install(self, idx: int, surface: str, ext_id: str,
                   version: str) -> None:
        self.done = idx
        self._current = f"{surface} {ext_id} {version}".strip()
        self._render_progress()
        self._flush()

    def on_hit(self, incident: str, rule: str, surface: str,
               ext_id: str, version: str, path: str,
               evidence: dict | None = None,
               message: str = "",
               preview: dict | None = None) -> None:
        # Erase the live line, print the HIT block, then re-render progress
        # on the row immediately below.
        self._w(f"\r{CLEAR_LINE}")
        self._w(f"  {RED}{BOLD}HIT{RESET}  {RED}{incident}{RESET}  "
                f"{YELLOW}{rule}{RESET}\n")
        self._w(f"       {DIM}surface={surface} ext={ext_id} v={version}{RESET}\n")
        self._w(f"       {DIM}{_truncate(path, _width() - 8)}{RESET}\n")
        if evidence:
            ev = "  ".join(f"{k}={evidence[k]}" for k in sorted(evidence))
            self._w(f"       {DIM}evidence:{RESET} {_truncate(ev, _width() - 18)}\n")
        if message and message != rule:
            self._w(f"       {DIM}message: {message}{RESET}\n")
        if preview:
            occ = preview["total_matches"]
            occ_s = f"{occ} occurrence{'' if occ == 1 else 's'}"
            self._w(f"       {DIM}match:{RESET}    {YELLOW}{preview['match']!r}"
                    f"{RESET} {DIM}@ {os.path.basename(preview['file'])}"
                    f":{preview['line']} ({occ_s}){RESET}\n")
            snippet = _truncate(preview["snippet"], _width() - 20)
            self._w(f"       {DIM}context:  ...{snippet}...{RESET}\n")
        self.hits += 1
        self._render_progress()
        self._flush()

    def _render_progress(self) -> None:
        w = _width()
        # Reserve room for "[bar] DDD/DDD PPP% hits=N  > <current>"
        meta_w = 26  # `] DDD/DDD PPP% hits=N  `
        bar_w = max(10, min(40, w // 3))
        pct = (self.done / self.total) if self.total else 1.0
        fill = int(pct * bar_w)
        bar = "#" * fill + "." * (bar_w - fill)
        color = RED if self.hits else GREEN
        head = (f"{color}[{bar}]{RESET} "
                f"{self.done:>3}/{self.total:<3} {int(pct*100):>3}%  "
                f"hits={self.hits}")
        room = w - (bar_w + meta_w) - 2
        if self._current and room > 4:
            current = _truncate(self._current, room)
            tail = f"  {DIM}> {current}{RESET}"
        else:
            tail = ""
        self._w(f"\r{CLEAR_LINE}{head}{tail}")

    def finish(self, p50_ms: float, p99_ms: float, wall_ms: float,
               probes: list | None = None) -> None:
        self.done = self.total
        self._current = ""
        self._render_progress()
        self._w("\n")
        w = _width()
        bar = "=" * w

        if probes is not None:
            self._w(f"{DIM}{'-' * w}{RESET}\n")
            self._w(f" {BOLD}Surfaces scanned{RESET}\n")
            ordered = sorted(probes, key=lambda q: (
                not q.exists,
                -len(q.installations),
                q.kind, q.surface,
            ))
            for p in ordered:
                if p.exists:
                    tag = f"{GREEN}present{RESET}"
                    n = f"{len(p.installations):>3} installs"
                else:
                    tag = f"{DIM}missing{RESET}"
                    n = f"{DIM}  - installs{RESET}"
                root = _truncate(p.root, max(20, w - 50))
                self._w(f"  {p.surface:<18s} {p.kind:<8s} "
                        f"{tag}  {n}  {DIM}{root}{RESET}\n")

        status = (f"{RED}{BOLD}FLAGGED{RESET}" if self.hits
                  else f"{GREEN}{BOLD}CLEAN{RESET}")
        self._w(f"{BOLD}{CYAN}{bar}{RESET}\n")
        present = sum(1 for p in (probes or []) if p.exists)
        if probes is not None:
            self._w(f" {BOLD}Summary{RESET}  probed={len(probes)}  "
                    f"present={present}  installs={self.total}  "
                    f"hits={self.hits}  "
                    f"p50={p50_ms:.1f}ms  p99={p99_ms:.1f}ms  "
                    f"wall={wall_ms:.0f}ms\n")
        else:
            self._w(f" {BOLD}Summary{RESET}  installs={self.total}  "
                    f"hits={self.hits}  "
                    f"p50={p50_ms:.1f}ms  p99={p99_ms:.1f}ms  "
                    f"wall={wall_ms:.0f}ms\n")
        self._w(f" {BOLD}Status{RESET}   {status}\n")
        self._w(f"{BOLD}{CYAN}{bar}{RESET}\n")
        self._w(SHOW_CURSOR)
        self._flush()

    def abort(self) -> None:
        """Restore terminal state if we are interrupted."""
        self._w(f"\r{CLEAR_LINE}")
        self._w(SHOW_CURSOR)
        self._flush()
