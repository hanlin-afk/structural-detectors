"""Self-test for the shared scanio read primitives.

Run directly: ``PYTHONPATH=src python3 tests/test_scanio.py``.
"""

from __future__ import annotations

import io
import os
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from autoextdetector import scanio  # noqa: E402


def test_read_text_roundtrip() -> None:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "a.js")
        with open(p, "w", encoding="utf-8") as f:
            f.write("const x = 1;\n")
        assert scanio.read_text(p) == "const x = 1;\n"


def test_read_text_missing_returns_none() -> None:
    assert scanio.read_text("/no/such/file/xyz") is None
    assert scanio.read_bytes("/no/such/file/xyz") is None


def test_read_text_bad_bytes_never_raises() -> None:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "b.bin")
        with open(p, "wb") as f:
            f.write(b"\xff\xfe\x00bad\x80bytes")
        out = scanio.read_text(p)
        assert out is not None  # decoded with errors="replace"


def test_read_bytes_cap() -> None:
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "big.bin")
        with open(p, "wb") as f:
            f.write(b"A" * 5000)
        assert scanio.read_bytes(p, max_bytes=100) == b"A" * 100


def test_iter_chunks_reassembles_whole_file() -> None:
    payload = bytes((i % 256) for i in range(10_000))
    seen = io.BytesIO()
    for raw, _text in scanio.iter_chunks(io.BytesIO(payload),
                                         chunk_size=1024, overlap=64):
        seen.write(raw)
    assert seen.getvalue() == payload  # raw chunks are the undoctored bytes


def test_iter_chunks_overlap_keeps_boundary_signal_whole() -> None:
    # Place a marker token straddling a chunk boundary; with overlap, one
    # window must contain it intact even though it spans two raw reads.
    chunk_size = 1024
    marker = "EXFIL_TARGET_TOKEN"
    # Put the marker so it begins a few bytes before the first boundary.
    prefix = "x" * (chunk_size - 5)
    blob = (prefix + marker + "y" * 2000).encode("utf-8")
    found_whole = any(
        marker in text
        for _raw, text in scanio.iter_chunks(io.BytesIO(blob),
                                             chunk_size=chunk_size, overlap=64)
    )
    assert found_whole, "overlap failed to keep boundary-straddling token whole"


def test_iter_chunks_empty() -> None:
    assert list(scanio.iter_chunks(io.BytesIO(b""))) == []


def main() -> int:
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"PASS {fn.__name__}")
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
