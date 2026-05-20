"""Self-test for the NX-CONSOLE-2026-05 reference detector.

Runs the same shape the validate stage will run: produce fixtures via the
detector's own ``generate_*_sample`` writers, scan them, assert verdicts.
"""

from __future__ import annotations

import os
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "detectors"))

import nx_console_2026_05 as det  # noqa: E402
from autoextdetector.verdict import Risk  # noqa: E402


def _run(tmp: str) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []

    benign = det.generate_benign_sample(os.path.join(tmp, "benign.vsix"))
    v = det.scan(benign)
    out.append(("benign.vsix", v.risk.value, v.rule))
    assert v.risk == Risk.BENIGN, f"benign mis-flagged: {v.to_dict()}"

    mal = det.generate_malicious_sample(os.path.join(tmp, "mal.vsix"))
    v = det.scan(mal)
    out.append(("mal.vsix", v.risk.value, v.rule))
    assert v.risk == Risk.MALICIOUS, f"malicious not flagged: {v.to_dict()}"
    assert v.rule in {
        "npx-github-sha-from-activation",
        "activation-task-with-hidden-shell",
        "known-bad-orphan-commit-sha-referenced",
    }, f"unexpected rule: {v.rule}"

    codes = det.generate_codes_set_sample(os.path.join(tmp, "codes.js"))
    v = det.scan(codes)
    out.append(("codes.js", v.risk.value, v.rule))
    assert v.risk == Risk.MALICIOUS and v.rule == "error-code-allowlist", v.to_dict()

    creds = det.generate_creds_sample(os.path.join(tmp, "creds.js"))
    v = det.scan(creds)
    out.append(("creds.js", v.risk.value, v.rule))
    assert v.risk == Risk.MALICIOUS and v.rule == "credential-target-strings", v.to_dict()

    # Negative: plain benign .js should be BENIGN.
    plain = os.path.join(tmp, "plain.js")
    with open(plain, "wb") as f:
        f.write(b"module.exports = function () { return 42; };\n")
    v = det.scan(plain)
    out.append(("plain.js", v.risk.value, v.rule))
    assert v.risk == Risk.BENIGN, f"benign js mis-flagged: {v.to_dict()}"

    return out


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        for name, risk, rule in _run(tmp):
            print(f"{name:14s} {risk:9s} {rule}")
    print("OK")
