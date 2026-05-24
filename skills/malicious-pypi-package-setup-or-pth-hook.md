---
name: malicious-pypi-package-setup-or-pth-hook
description: Playbook + IOCs for malicious PyPI packages that execute code at install time via setup.py / PEP 517 build-backend hooks, or at import time via auto-executed .pth files. Both pathways have been used to deploy credential exfil and reverse-shell payloads in 2024-2026 PyPI removals (colorama typosquats, ctx, phpass, the W4SP / clones series).
target_surface: ["pypi-global", "pypi-user"]
output_contract: autoextdetector detector module exporting scan(path) -> Verdict + generate_*_sample
severity_default: high
incident_references:
  - generic family playbook
  - PyPI removals: ctx, colorama-typosquats, phpass, w4sp-stealer series
  - PEP 552 (the `.pth` mechanism)
---

# Malicious PyPI Package — Install / Import Hook Exfil Playbook

PyPI has two structural ways for a package to run code in a context
the user did not explicitly opt into:

1. **`setup.py` and PEP 517 backend hooks** run at install time when
   the package is built. Anything they do happens with the user's
   credentials and full filesystem access.
2. **`.pth` files** placed in `site-packages/` are auto-executed by
   `site.py` on every Python interpreter startup. PEP 552 allows
   `import …` lines, which means any malicious package can persist
   code execution simply by shipping a `.pth` file with a one-line
   `import`.

Both pathways have been weaponized.

---

## 1. Threat model

A canonical malicious PyPI package has at least one of:

A. **`setup.py` contains `subprocess`, `urllib.request`, `socket`,
   `http.client`, or `requests.{get,post}` calls** outside the
   ordinary `setuptools.setup(...)` declaration. The combined
   shape "install-time + network or subprocess" is the signal.
B. **A `.pth` file in the package** that contains `import` of a
   module that itself performs network I/O or subprocess execution
   (the `.pth` runs the import at every interpreter startup —
   persistence without ever being "imported" by user code).
C. **A `__init__.py`** in the package's top-level distribution
   directory that performs network I/O on import (i.e., side-effects
   at `import foo` time, where `foo` is a typosquatted name of a
   popular package).

(C) is the typosquat-on-import shape; (B) is the persistence shape;
(A) is the install-time shape.

---

## 2. Detection signals

### 2.1 Structural signals

| id | rule | severity |
|---|---|---|
| `setup-py-runs-subprocess-or-network` | A `setup.py` exists AND contains one of: `subprocess.{Popen,run,call,check_output,check_call}`, `os.system(`, `os.popen(`, `urllib.request.{urlopen,Request}`, `http.client.{HTTPConnection,HTTPSConnection}`, `socket.{socket,create_connection}`, `requests.{get,post,put}`. The call must be outside a `__name__ == "__main__"` guard (a guarded block is only run when the file is directly executed; `pip install` does run `setup.py` directly, so the guard doesn't actually exempt — but rule-wise we still treat unguarded calls as the stronger signal). | high |
| `pth-file-with-import` | The package ships a `.pth` file (any file in the distribution root with extension `.pth`) AND its content contains a non-comment line starting with `import ` or containing `;import `. | high |
| `init-py-import-side-effect-network` | The package's top-level `__init__.py` contains, at module scope (not inside a function or class), one of: `urllib.request.urlopen(`, `requests.get(`, `requests.post(`, `socket.create_connection(`, `subprocess.{Popen,run}`. | high |

### 2.2 Argument-level discrimination

- A `setup.py` that uses `subprocess` to detect platform via
  `subprocess.check_output(["uname", "-m"])` is a build-time platform
  detect, not exfil. Distinguish by argv shape: subprocess of `uname`,
  `gcc`, `clang`, `pkg-config`, `python`/`python3`, `pip`, `make`,
  `cmake`, `ninja`, `git` is benign.
- A `setup.py` with `urllib.request.urlopen` whose URL literal is a
  PyPI sdist URL (`https://files.pythonhosted.org/...`) is benign —
  some packages fetch their own metadata. Distinguish by host.

### 2.3 Network destination

For the `setup-py-runs-subprocess-or-network` and
`init-py-import-side-effect-network` rules, prefer to require the URL
literal (or the subprocess command's redirected output target) be on
a non-PyPI / non-github / non-localhost host. This narrows precision.

---

## 3. Detector contract

Standard. `INCIDENT_ID = "PYPI-PKG-SETUP-OR-PTH-HOOK"`.

The input is one installed package: a `*.dist-info/` directory plus
the on-disk top-level package directory (e.g. `requests/`). Read the
`*.dist-info/RECORD` to enumerate shipped files; specifically look
for `*.pth` and the top-level `__init__.py`. If the package was
installed from a source distribution, `setup.py` may have been
deleted post-install — fall back to the corresponding source
distribution under the build cache if present (best effort; if
absent, just check `.pth` and `__init__.py`).

If the input is not a Python distribution, return `BENIGN
no-known-signals`.

---

## 4. Out of scope

- Conda packages. Different install metadata format, separate
  playbook.
- Wheels that ship native extensions (`*.so`, `*.pyd`). The
  native-binary scanning belongs to the sibling IDE-extension native
  helper playbook; that scanner would apply here too if it knew where
  to look.
- Detecting which packages are themselves typosquats of popular
  names. That's a curation / advisory-feed problem, not static
  analysis — Bumblebee + OSV is the right tool.
