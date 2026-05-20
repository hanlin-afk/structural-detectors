# `samples/third-party/` — live malware zone

Contents of this directory are **never committed**. Everything except
this README is gitignored.

Populate with `tools/fetch_samples.py`:

```
python3 tools/fetch_samples.py nx-stage2       # SHA-verified GitHub blob fetch
python3 tools/fetch_samples.py nx-stage2-pkgjson
python3 tools/fetch_samples.py all
```

The fetcher SHA-256-verifies every download against a constant baked
in from the playbook's IOC set before writing — files that don't
match the expected hash are discarded.

## Operational notes

- These files are **live samples** of credential-stealer payloads
  from real supply-chain compromises. Treat them as such: scan in
  a sandboxed environment (microVM / gVisor / sandbox-exec wrap of
  the `_runner.py` subprocess), never execute outside the scanner.
- The scanner itself is structurally safe — `_runner.py` denies
  network imports at module load and runs each detector in a
  subprocess with `RLIMIT_AS` / `RLIMIT_CPU` / `RLIMIT_NOFILE`
  applied. But OS-level filesystem isolation is **not** in the
  default `_runner.py` (see `docs/boundary.md`); deployment-side
  sandboxing is required for unattended scanning of populated
  `samples/third-party/`.
- If you populate this directory, the eval flow can add a
  `eval/cases/<name>/` pointing at the real bytes as a held-out
  ground-truth case. That is the highest-confidence test in the
  corpus.
