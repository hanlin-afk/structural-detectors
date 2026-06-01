"""Shared file-reading primitives for detectors.

Every detector reads suspect files the same way: bounded, decoded
defensively, never raising on bad bytes. Historically each detector
carried its own ``_read_text`` with a *different* cap — from 1 MB
(``NPM-PKG-POSTINSTALL-EXFIL``) to unbounded — and a flat cap silently
truncated large bundles, hiding any signal past the limit. That is the
failure mode documented in ``NX-CONSOLE-2026-05``: an 8 MB cap hid
``ShellExecution`` calls in github.copilot-chat's 13 MB ``cli.js`` and
verdicted the file on incomplete evidence. The same hole let a multi-MB
malicious npm install bundle (e.g. the Shai-Hulud worm's ~3-4 MB
``bundle.js``) read only its first megabyte. This module centralises the
policy so every detector inherits one ceiling.

Two reading strategies:

- ``read_text`` / ``read_bytes`` — whole-file read up to a generous
  ceiling (``MAX_TEXT_BYTES``), returned as one contiguous buffer. There
  are no chunk boundaries, so multi-pass / random-access detector logic
  (walking text around a match, counting tokens over the whole file) is
  unaffected. The ceiling is high enough to cover any real artifact
  (largest observed ~16 MB) while staying well under the runner's
  ``RLIMIT_AS`` so a pathological input cannot OOM.

- ``iter_chunks`` — memory-bounded streaming with overlap, for detectors
  that only accumulate counters / regex hits and want NO cap at all. Each
  yielded window carries the previous block's ``OVERLAP``-byte tail, so a
  signal straddling a chunk boundary is never split. Extracted verbatim
  from ``NX-CONSOLE-2026-05``'s ``_scan_stream`` loop.

Imports only ``os`` + builtins so the module stays loadable under the
runner's import deny-list (``_runner.py``).
"""

from __future__ import annotations

import os
from typing import IO, Iterator, Optional

# Whole-file read ceiling. Covers any real extension/package artifact
# (largest observed ~16 MB) with margin, while staying well under the
# runner's default 512 MB RLIMIT_AS so a single pathological file can't
# exhaust memory.
MAX_TEXT_BYTES = 64 * 1024 * 1024

# Streaming-scan parameters for ``iter_chunks``. OVERLAP must exceed the
# longest single signal any detector matches, so a token straddling a
# chunk boundary still appears whole in the next window.
CHUNK_SIZE = 4 * 1024 * 1024
OVERLAP = 64 * 1024


def read_bytes(path: str, *, max_bytes: int = MAX_TEXT_BYTES) -> Optional[bytes]:
    """Read up to ``max_bytes`` bytes from ``path``.

    Returns the bytes, or ``None`` if the file cannot be opened/read.
    """
    try:
        with open(path, "rb") as f:
            return f.read(max_bytes)
    except OSError:
        return None


def read_text(path: str, *, max_bytes: int = MAX_TEXT_BYTES,
              encoding: str = "utf-8") -> Optional[str]:
    """Read up to ``max_bytes`` bytes from ``path`` and decode them with
    ``errors="replace"``.

    Never raises on malformed bytes; returns ``None`` only when the file
    itself cannot be opened/read.
    """
    data = read_bytes(path, max_bytes=max_bytes)
    if data is None:
        return None
    return data.decode(encoding, "replace")


def iter_chunks(reader: IO[bytes], *, chunk_size: int = CHUNK_SIZE,
                overlap: int = OVERLAP) -> Iterator[tuple[bytes, str]]:
    """Stream ``reader`` in ``chunk_size`` blocks with overlap.

    Yields ``(raw, text)`` per block, where ``raw`` is the undoctored
    bytes just read (use it for hashing / byte accounting) and ``text`` is
    the UTF-8 (``errors="replace"``) decode of the previous block's
    ``overlap``-byte tail prepended to ``raw``. The overlap guarantees a
    signal split across a chunk boundary appears whole in the next window.

    Imposes no total cap — the caller decides when to stop. ``reader`` is
    any object with a ``read(n) -> bytes`` method (a file opened ``"rb"``,
    a ``zipfile`` member, an ``io.BytesIO``, etc.).
    """
    prev_tail = b""
    while True:
        raw = reader.read(chunk_size)
        if not raw:
            break
        combined = prev_tail + raw
        text = combined.decode("utf-8", "replace")
        yield raw, text
        prev_tail = combined[-overlap:] if len(combined) >= overlap else combined
