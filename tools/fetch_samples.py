"""Fetch known-malicious samples by SHA from official sources.

Sources (in order of preference):

1. GitHub blob API — for blobs reachable by SHA in an official repo, even
   if the commit is orphaned. The Nx Console stage-2 payload lives at a
   known blob SHA inside an orphan commit in github.com/nrwl/nx; the
   advisory itself identifies the commit and blob.

2. (Future) MalwareBazaar — SHA256 lookup against abuse.ch for VSIX /
   CRX artifacts that aren't in any git repo.

Every download is SHA-256 verified against a constant baked in below
(sourced from the playbook's IOC set, `skills/...stealer.md` §5). If
the hash doesn't match, the bytes are discarded — we never write
something we can't attribute.

Output lands in ``samples/third-party/<name>``. That directory is the
"contains live malware" zone — `samples/third-party/README.md`
documents the boundary.

USAGE:

    python3 tools/fetch_samples.py nx-stage2
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class GhBlobSample:
    name: str            # filename to write into samples/third-party/
    owner: str
    repo: str
    blob_sha: str        # git blob SHA (40 hex)
    file_sha256: str     # expected sha-256 of the raw bytes (64 hex)
    description: str


# Samples sourced from the May 2026 nrwl/nx incident. Blob + file
# hashes are from playbook §5 / advisory-001.md / blogpost-001.md.
SAMPLES: dict[str, GhBlobSample] = {
    "nx-stage2": GhBlobSample(
        name="nx_console_2026_05_stage2.js",
        owner="nrwl",
        repo="nx",
        blob_sha="acfc3f957a63b4cde93ff645f2b6bf26a8ed1bbf",
        file_sha256="e7347d90653efc565f03733a95e9209d78f9cfa81e31ff2b2dd9d48d75a4b8b1",
        description=("498 KB obfuscated stage-2 dropper from the orphan "
                     "commit 558b09d7 in nrwl/nx. Fetched via the GitHub "
                     "blob API; the commit is unreachable from any "
                     "branch but the blob is fetchable by SHA."),
    ),
    "nx-stage2-pkgjson": GhBlobSample(
        name="nx_console_2026_05_stage2_package.json",
        owner="nrwl",
        repo="nx",
        blob_sha="9d88f040c44b5f4d5f9db15ff89310776c168e99",
        file_sha256="43f2b001846c4966073ebffa5be8f15e491a1e7d32bbd805d57406ff540e0dd9",
        description=("Dropper package.json from the same orphan commit. "
                     "Declares dependency on `bun` to bring in the Bun "
                     "runtime as a side-effect."),
    ),
}


def _fetch_gh_blob(s: GhBlobSample, token: str | None) -> bytes:
    url = f"https://api.github.com/repos/{s.owner}/{s.repo}/git/blobs/{s.blob_sha}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "autoextdetector-fetch-samples/1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        raise SystemExit(
            f"github blob fetch failed: HTTP {e.code} {e.reason}\n"
            f"url: {url}\n"
            f"body: {e.read()[:400].decode('utf-8', 'replace')}"
        )
    obj = json.loads(body)
    encoding = obj.get("encoding")
    if encoding != "base64":
        raise SystemExit(f"unexpected blob encoding: {encoding!r}")
    return base64.b64decode(obj["content"])


def fetch(sample_key: str, out_dir: str, token: str | None = None) -> str:
    s = SAMPLES[sample_key]
    os.makedirs(out_dir, exist_ok=True)
    target = os.path.join(out_dir, s.name)

    if os.path.exists(target):
        with open(target, "rb") as f:
            existing = f.read()
        actual = hashlib.sha256(existing).hexdigest()
        if actual == s.file_sha256:
            print(f"OK {target} already present and SHA-verified")
            return target
        else:
            raise SystemExit(
                f"{target} exists with SHA {actual}, expected {s.file_sha256} — "
                f"refusing to overwrite. Delete it manually if intentional."
            )

    print(f"fetching {sample_key}: {s.owner}/{s.repo} blob {s.blob_sha[:12]}...")
    data = _fetch_gh_blob(s, token)
    actual = hashlib.sha256(data).hexdigest()
    if actual != s.file_sha256:
        raise SystemExit(
            f"SHA-256 mismatch: got {actual}, expected {s.file_sha256}\n"
            f"Will NOT write the file. Either the source has changed or the "
            f"hash constant is wrong."
        )

    with open(target, "wb") as f:
        f.write(data)
    print(f"OK {target} ({len(data)} bytes, sha256 {actual})")
    return target


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fetch_samples")
    p.add_argument("sample", choices=list(SAMPLES) + ["all"],
                   help="which sample key to fetch")
    p.add_argument("--out-dir", default="samples/third-party")
    p.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"),
                   help="optional GitHub token (raises the 60/hour rate limit)")
    args = p.parse_args(argv)

    keys = list(SAMPLES) if args.sample == "all" else [args.sample]
    for k in keys:
        fetch(k, args.out_dir, args.token)
    return 0


if __name__ == "__main__":
    sys.exit(main())
