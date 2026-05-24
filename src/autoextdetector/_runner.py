"""Subprocess-sandboxed detector runner. Never invoked directly by humans.

Layers:

1. **Process isolation** — the parent (``validate.py``) spawns one of these
   per (detector, case). Crashes / OOM / hangs are bounded.
2. **Import deny-list** — installs an ``sys.meta_path`` finder that rejects
   modules a static structural detector has no legitimate use for: networking,
   subprocess execution, ctypes, multiprocessing, dynamic compilation.
   Stdlib essentials (``os``, ``re``, ``json``, ``hashlib``, ``zipfile``)
   stay reachable because the detector needs them.
3. **Resource limits** — RLIMIT_AS (memory), RLIMIT_CPU (wall + CPU),
   RLIMIT_NOFILE. Best-effort: Linux honors them strictly, macOS partially.
4. **cwd jail** — the child is chdir'd into the case's input directory.
   It cannot accidentally relative-path its way into the host repo.

This is defense in depth, not a true sandbox. A real deployment runs each
of these in a microVM / gVisor / sandbox-exec on macOS. This module is the
in-process layer that all of those wrap.
"""

from __future__ import annotations

import argparse
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import resource
import sys
import time
from typing import Sequence


# Modules a static, structural extension scanner has no business importing.
# Note: ``os`` is intentionally allowed because the detector uses ``os.path``
# and ``os.walk``. The boundary is process- and filesystem-isolation, not
# "detector can't see os".
_DENIED_TOP_LEVEL: frozenset[str] = frozenset({
    "socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx",
    "subprocess", "pty", "asyncio", "selectors",
    "ctypes", "cffi",
    "multiprocessing", "concurrent",
    "smtplib", "ftplib", "telnetlib", "imaplib", "poplib", "nntplib",
    "xmlrpc", "wsgiref",
})

# Submodules under a denied top-level that are pure string/data manipulation
# and carry no network or IPC capability — these are still allowed because
# detectors legitimately use them for URL parsing, HTTP-header header field
# parsing, etc.
_ALLOWED_SUBMODULES: frozenset[str] = frozenset({
    "urllib.parse",       # URL string parse / build; no I/O
    "urllib.parse.urlparse",
    "urllib.parse.parse_qs",
    "urllib.parse.urlsplit",
    "urllib.parse.unquote",
    "urllib.parse.quote",
    "http.client.responses",   # status-code -> phrase table; no socket
})


class _DenyFinder(importlib.abc.MetaPathFinder):
    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None = None,
        target: object | None = None,
    ) -> importlib.machinery.ModuleSpec | None:
        top = fullname.split(".", 1)[0]
        if top not in _DENIED_TOP_LEVEL:
            return None
        # Allow specific pure-string submodules even when the top-level is
        # blanket-denied for its network surface.
        if fullname in _ALLOWED_SUBMODULES:
            return None
        # Also allow any submodule whose dotted prefix is in the allowlist.
        for allow in _ALLOWED_SUBMODULES:
            if fullname.startswith(allow + "."):
                return None
        # Allow the parent *package* itself (e.g. ``urllib`` when
        # ``urllib.parse`` is on the allowlist) so the submodule load can
        # proceed. The package import alone exposes no I/O surface.
        for allow in _ALLOWED_SUBMODULES:
            if allow.startswith(fullname + "."):
                return None
        raise ImportError(
            f"runner: import of '{fullname}' is denied for detectors"
        )


def _apply_resource_limits(mem_mb: int, cpu_s: int, nofile: int) -> None:
    try:
        b = mem_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (b, b))
    except (ValueError, OSError):
        pass  # macOS often rejects RLIMIT_AS; rely on outer wall-clock kill
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
    except (ValueError, OSError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
    except (ValueError, OSError):
        pass


def _load_detector(detector_path: str):
    spec = importlib.util.spec_from_file_location("_detector_under_test", detector_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load detector at {detector_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autoextdetector._runner")
    p.add_argument("--detector", required=True, help="path to detector .py")
    p.add_argument("--case-input", required=True, help="path to scan")
    p.add_argument("--mem-mb", type=int, default=512)
    p.add_argument("--cpu-s", type=int, default=30)
    p.add_argument("--nofile", type=int, default=256)
    args = p.parse_args(argv)

    # Install deny finder FIRST so it covers the detector's own imports.
    sys.meta_path.insert(0, _DenyFinder())
    _apply_resource_limits(args.mem_mb, args.cpu_s, args.nofile)

    detector_path = os.path.abspath(args.detector)
    case_input = os.path.abspath(args.case_input)

    # cwd jail: chdir into the case dir so any relative I/O lands here.
    if os.path.isdir(case_input):
        os.chdir(case_input)
    else:
        os.chdir(os.path.dirname(case_input) or ".")

    t0 = time.perf_counter()
    try:
        det = _load_detector(detector_path)
        scan = getattr(det, "scan", None)
        if not callable(scan):
            raise AttributeError("detector has no callable scan()")
        verdict = scan(case_input)
    except ImportError as e:
        print(json.dumps({
            "ok": False, "stage": "import-denied", "error": str(e),
            "wall_ms": (time.perf_counter() - t0) * 1000.0,
        }))
        return 3
    except Exception as e:  # noqa: BLE001
        print(json.dumps({
            "ok": False, "stage": "scan-crash",
            "error": f"{type(e).__name__}: {e}",
            "wall_ms": (time.perf_counter() - t0) * 1000.0,
        }))
        return 4

    wall_ms = (time.perf_counter() - t0) * 1000.0
    to_dict = getattr(verdict, "to_dict", None)
    payload = to_dict() if callable(to_dict) else {
        "risk": getattr(getattr(verdict, "risk", None), "value", "UNKNOWN"),
        "rule": getattr(verdict, "rule", ""),
        "evidence": getattr(verdict, "evidence", {}),
        "message": getattr(verdict, "message", ""),
        "incident": getattr(verdict, "incident", None),
    }
    print(json.dumps({"ok": True, "verdict": payload, "wall_ms": wall_ms}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
