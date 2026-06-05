"""Detector for malicious PyPI packages using setup.py / PEP 517 hooks
or auto-executed .pth files for credential exfil / persistence.

Citations:
- Playbook: malicious-pypi-package-setup-or-pth-hook (§1, §2, §3)
- PEP 552 (.pth auto-import mechanism via site.py)
- PyPI removals: ctx, colorama-typosquat family, phpass, W4SP-stealer clones

Strategy (per skill §2):
  R1 setup-py-runs-subprocess-or-network
  R2 pth-file-with-import
  R3 init-py-import-side-effect-network

The input `path` is a directory representing one installed package: it
may contain a `*.dist-info/` directory plus the top-level package
directory (e.g. `requests/`) and optionally a retained `setup.py` from
the source distribution. If `path` is not a Python distribution shape,
return BENIGN no-known-signals.
"""

from __future__ import annotations

import ast
import os
import re
from typing import Optional

from autoextdetector.verdict import Risk, Verdict
from autoextdetector import scanio

INCIDENT_ID = "PYPI-PKG-SETUP-OR-PTH-HOOK"
APPLIES_TO_KINDS = {'pypi'}
RULE_SETUP = "setup-py-runs-subprocess-or-network"
RULE_PTH = "pth-file-with-import"
RULE_INIT = "init-py-import-side-effect-network"
RULE_OBFUS = "obfuscated-exec-of-decoded-payload"
RULE_CLEAN = "no-known-signals"

# --- §2.4 staged-payload dropper: exec/eval of a runtime-decoded blob ---
# The Python analogue of the npm install-hook-obfuscated-dropper. A huge
# share of PyPI malware (W4SP/ctx clones and the May-June 2026 wave) hides
# its real payload as base64/hex/marshal/zlib and runs it through exec/eval,
# so the URL and credential access never appear as source literals and the
# network/subprocess rules above see nothing. We convict on the conjunction
# of a dynamic-exec sink wrapping a binary-deobfuscation call — never on a
# bare exec (legit `exec(open('_version.py').read())` has no decode and is
# left benign).
_EXEC_SINK_NAMES = {"exec", "eval"}
# Leaf function names that mean "turn bytes/str into other bytes" — these are
# essentially never benign as the argument to exec/eval.
_DECODE_LEAF_NAMES = {
    "b64decode", "urlsafe_b64decode", "standard_b64decode",
    "b32decode", "b16decode", "a85decode", "b85decode",
    "fromhex", "unhexlify", "decompress", "decode",
}
# 'loads' (marshal/pickle) and 'decode' (codecs) are ambiguous, so they are
# only honored when the receiver names a known binary-codec module.
_DECODE_QUALIFIED = {
    ("marshal", "loads"), ("pickle", "loads"),
    ("codecs", "decode"), ("zlib", "decompress"),
    ("gzip", "decompress"), ("lzma", "decompress"), ("bz2", "decompress"),
    ("base64", "decode"),
}

# --- argv shapes considered benign build-time tooling (skill §2.2) ---
BENIGN_SUBPROCESS_ARGV0 = {
    "uname", "gcc", "clang", "pkg-config", "python", "python3",
    "pip", "pip3", "make", "cmake", "ninja", "git", "cc", "ld",
    "ar", "ranlib", "install_name_tool", "otool",
}

# --- benign URL hosts (skill §2.2 / §2.3) ---
BENIGN_URL_HOST_RE = re.compile(
    r"https?://("
    r"files\.pythonhosted\.org|"
    r"pypi\.org|"
    r"pypi\.python\.org|"
    r"github\.com|"
    r"raw\.githubusercontent\.com|"
    r"objects\.githubusercontent\.com|"
    r"localhost|"
    r"127\.0\.0\.1|"
    r"0\.0\.0\.0"
    r")(?:[:/]|$)",
    re.IGNORECASE,
)

URL_LITERAL_RE = re.compile(r"https?://[^\s'\"<>)]+", re.IGNORECASE)

# Sentinel attribute chains we look for inside calls.
NETWORK_CHAINS = (
    ("urllib", "request", "urlopen"),
    ("urllib", "request", "Request"),
    ("http", "client", "HTTPConnection"),
    ("http", "client", "HTTPSConnection"),
    ("socket", "socket"),
    ("socket", "create_connection"),
    ("requests", "get"),
    ("requests", "post"),
    ("requests", "put"),
)

SUBPROCESS_CHAINS = (
    ("subprocess", "Popen"),
    ("subprocess", "run"),
    ("subprocess", "call"),
    ("subprocess", "check_output"),
    ("subprocess", "check_call"),
    ("os", "system"),
    ("os", "popen"),
)


# ----- AST helpers ----------------------------------------------------

def _attr_chain(node: ast.AST) -> tuple[str, ...]:
    """Return the dotted chain for Attribute(...) / Name nodes, else ()."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return tuple(parts)
    return ()


def _chain_matches(chain: tuple[str, ...], suffix: tuple[str, ...]) -> bool:
    return len(chain) >= len(suffix) and chain[-len(suffix):] == suffix


def _first_str_arg(call: ast.Call) -> Optional[str]:
    for a in call.args:
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            return a.value
        if isinstance(a, (ast.List, ast.Tuple)):
            for elt in a.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    return elt.value
                return None
    return None


def _call_url_literal(call: ast.Call) -> Optional[str]:
    for a in list(call.args) + [kw.value for kw in call.keywords]:
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            m = URL_LITERAL_RE.search(a.value)
            if m:
                return m.group(0)
    return None


# ----- Staged-payload (obfuscated exec) detection ---------------------

def _exec_sink_name(call: ast.Call) -> Optional[str]:
    """Return 'exec'/'eval' if this call is a dynamic-code sink, else None."""
    func = call.func
    if isinstance(func, ast.Name) and func.id in _EXEC_SINK_NAMES:
        return func.id
    if isinstance(func, ast.Attribute) and func.attr in _EXEC_SINK_NAMES:
        return func.attr  # e.g. builtins.exec
    return None


def _decode_call_name(call: ast.Call) -> Optional[str]:
    """Return a label if this call is a binary-deobfuscation call, else None."""
    func = call.func
    if isinstance(func, ast.Name):
        if func.id in _DECODE_LEAF_NAMES:  # `from base64 import b64decode`
            return func.id
        return None
    if isinstance(func, ast.Attribute):
        attr = func.attr
        if attr in _DECODE_LEAF_NAMES:
            return attr
        recv = func.value
        if isinstance(recv, ast.Name) and (recv.id, attr) in _DECODE_QUALIFIED:
            return f"{recv.id}.{attr}"
        if isinstance(recv, ast.Attribute) and (recv.attr, attr) in _DECODE_QUALIFIED:
            return f"{recv.attr}.{attr}"
    return None


def _exec_of_decoded(exec_call: ast.Call) -> Optional[str]:
    """If any argument subtree of an exec/eval call contains a decode call,
    return the decode label. `compile(...)` and `.decode()` wrappers are
    transparently traversed because we walk the whole argument subtree."""
    for arg in list(exec_call.args) + [kw.value for kw in exec_call.keywords]:
        for sub in ast.walk(arg):
            if isinstance(sub, ast.Call):
                label = _decode_call_name(sub)
                if label:
                    return label
    return None


def _find_obfuscated_exec(tree: ast.AST, rel: str,
                          module_scope_only: bool = False) -> Optional[Verdict]:
    """§2.4: dynamic-exec sink wrapping a runtime-decoded payload."""
    if module_scope_only:
        nodes = []
        for stmt in getattr(tree, "body", []):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            nodes.extend(ast.walk(stmt))
    else:
        nodes = ast.walk(tree)
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        sink = _exec_sink_name(node)
        if sink is None:
            continue
        decode = _exec_of_decoded(node)
        if decode is not None:
            return Verdict(
                risk=Risk.MALICIOUS,
                rule=RULE_OBFUS,
                evidence={
                    "file": rel,
                    "sink": sink,
                    "decode": decode,
                    "lineno": node.lineno,
                },
                message=RULE_OBFUS,
                incident=INCIDENT_ID,
            )
    return None


# ----- Per-file analysis ----------------------------------------------

def _analyze_setup_py(src: str, rel: str) -> Optional[Verdict]:
    """Skill §2.1: setup-py-runs-subprocess-or-network."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None

    # §2.4: exec/eval of a decoded payload (checked first — the obfuscated
    # shape often has no plaintext network/subprocess call to catch).
    v = _find_obfuscated_exec(tree, rel)
    if v is not None:
        return v

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if not chain:
            continue

        # Network call?
        for sfx in NETWORK_CHAINS:
            if _chain_matches(chain, sfx):
                url = _call_url_literal(node)
                if url and BENIGN_URL_HOST_RE.match(url):
                    # explicitly benign host literal
                    continue
                return Verdict(
                    risk=Risk.MALICIOUS,
                    rule=RULE_SETUP,
                    evidence={
                        "file": rel,
                        "call": ".".join(chain),
                        "url": url or "",
                        "lineno": node.lineno,
                    },
                    message=RULE_SETUP,
                    incident=INCIDENT_ID,
                )

        # Subprocess call?
        for sfx in SUBPROCESS_CHAINS:
            if _chain_matches(chain, sfx):
                argv0 = _first_str_arg(node)
                if argv0:
                    base = os.path.basename(argv0).split()[0] if argv0 else ""
                    if base in BENIGN_SUBPROCESS_ARGV0:
                        continue
                return Verdict(
                    risk=Risk.MALICIOUS,
                    rule=RULE_SETUP,
                    evidence={
                        "file": rel,
                        "call": ".".join(chain),
                        "argv0": argv0 or "",
                        "lineno": node.lineno,
                    },
                    message=RULE_SETUP,
                    incident=INCIDENT_ID,
                )
    return None


def _analyze_pth(content: str, rel: str) -> Optional[Verdict]:
    """Skill §2.1: pth-file-with-import (PEP 552)."""
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # PEP 552: lines starting with 'import ' are executed.
        if line.startswith("import ") or ";import " in line or "; import " in line:
            return Verdict(
                risk=Risk.MALICIOUS,
                rule=RULE_PTH,
                evidence={"file": rel, "line": line[:200]},
                message=RULE_PTH,
                incident=INCIDENT_ID,
            )
    return None


def _analyze_init_py(src: str, rel: str) -> Optional[Verdict]:
    """Skill §2.1: init-py-import-side-effect-network.

    Only flag calls at MODULE SCOPE (not inside def/class).
    """
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None

    # §2.4: module-scope exec/eval of a decoded payload (import-time dropper).
    v = _find_obfuscated_exec(tree, rel, module_scope_only=True)
    if v is not None:
        return v

    suspicious = NETWORK_CHAINS + (
        ("subprocess", "Popen"),
        ("subprocess", "run"),
    )

    for stmt in tree.body:
        # Skip function/class definitions entirely (not module scope exec).
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for node in ast.walk(stmt):
            if not isinstance(node, ast.Call):
                continue
            chain = _attr_chain(node.func)
            if not chain:
                continue
            for sfx in suspicious:
                if _chain_matches(chain, sfx):
                    url = _call_url_literal(node)
                    if url and BENIGN_URL_HOST_RE.match(url):
                        continue
                    return Verdict(
                        risk=Risk.MALICIOUS,
                        rule=RULE_INIT,
                        evidence={
                            "file": rel,
                            "call": ".".join(chain),
                            "url": url or "",
                            "lineno": node.lineno,
                        },
                        message=RULE_INIT,
                        incident=INCIDENT_ID,
                    )
    return None


# ----- Distribution shape detection -----------------------------------

def _looks_like_distribution(root: str) -> bool:
    """A directory is a 'package' input if it contains any of:
       - a *.dist-info dir
       - a setup.py
       - a *.pth file
       - a subdir with __init__.py
    """
    try:
        entries = os.listdir(root)
    except OSError:
        return False
    for name in entries:
        full = os.path.join(root, name)
        if name.endswith(".dist-info") and os.path.isdir(full):
            return True
        if name == "setup.py" and os.path.isfile(full):
            return True
        if name.endswith(".pth") and os.path.isfile(full):
            return True
        if os.path.isdir(full):
            if os.path.isfile(os.path.join(full, "__init__.py")):
                return True
    return False


def _iter_candidate_files(root: str):
    """Yield (kind, abs_path, rel_path) tuples to analyze."""
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip noisy dirs
        dirnames[:] = [d for d in dirnames if d not in {"__pycache__", ".git"}]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            if fn == "setup.py":
                yield ("setup", full, rel)
            elif fn.endswith(".pth"):
                # Skip .pth files inside dist-info (those are RECORD-only refs)
                if ".dist-info" in dirpath:
                    continue
                yield ("pth", full, rel)
            elif fn == "__init__.py":
                # Only consider top-level package __init__.py — i.e., immediate
                # subdir of root, not deeply nested.
                parent = os.path.dirname(full)
                if os.path.dirname(parent) == os.path.abspath(root) or \
                   os.path.dirname(parent) == root:
                    yield ("init", full, rel)


def _read_text(path: str) -> Optional[str]:
    return scanio.read_text(path)


# ----- Public entry points --------------------------------------------

def scan(path: str) -> Verdict:
    if not os.path.exists(path):
        return Verdict(
            risk=Risk.UNKNOWN,
            rule="input-missing",
            evidence={"path": path},
            message="input-missing",
            incident=INCIDENT_ID,
        )

    # Allow scan of a single file too (defensive).
    if os.path.isfile(path):
        fn = os.path.basename(path)
        text = _read_text(path)
        if text is None:
            return Verdict(
                risk=Risk.UNKNOWN,
                rule="unreadable",
                evidence={"path": path},
                message="unreadable",
                incident=INCIDENT_ID,
            )
        if fn == "setup.py":
            v = _analyze_setup_py(text, fn)
            if v:
                return v
        elif fn.endswith(".pth"):
            v = _analyze_pth(text, fn)
            if v:
                return v
        elif fn == "__init__.py":
            v = _analyze_init_py(text, fn)
            if v:
                return v
        return Verdict(
            risk=Risk.BENIGN,
            rule=RULE_CLEAN,
            evidence={"file": fn},
            message=RULE_CLEAN,
            incident=INCIDENT_ID,
        )

    if not os.path.isdir(path):
        return Verdict(
            risk=Risk.UNKNOWN,
            rule="input-shape",
            evidence={"path": path},
            message="input-shape",
            incident=INCIDENT_ID,
        )

    if not _looks_like_distribution(path):
        return Verdict(
            risk=Risk.BENIGN,
            rule=RULE_CLEAN,
            evidence={"reason": "not-a-python-distribution"},
            message=RULE_CLEAN,
            incident=INCIDENT_ID,
        )

    # Walk candidate files. First MALICIOUS wins.
    examined = 0
    for kind, full, rel in _iter_candidate_files(path):
        text = _read_text(full)
        if text is None:
            continue
        examined += 1
        v: Optional[Verdict] = None
        if kind == "setup":
            v = _analyze_setup_py(text, rel)
        elif kind == "pth":
            v = _analyze_pth(text, rel)
        elif kind == "init":
            v = _analyze_init_py(text, rel)
        if v is not None:
            return v

    return Verdict(
        risk=Risk.BENIGN,
        rule=RULE_CLEAN,
        evidence={"files_examined": examined},
        message=RULE_CLEAN,
        incident=INCIDENT_ID,
    )


# ----- Sample generators ----------------------------------------------

def generate_benign_sample(out_path: str) -> str:
    """A vanilla, well-behaved package distribution layout."""
    root = out_path
    os.makedirs(root, exist_ok=True)
    di = os.path.join(root, "examplepkg-1.0.0.dist-info")
    os.makedirs(di, exist_ok=True)
    with open(os.path.join(di, "METADATA"), "w", encoding="utf-8") as f:
        f.write("Metadata-Version: 2.1\nName: examplepkg\nVersion: 1.0.0\n")
    with open(os.path.join(di, "RECORD"), "w", encoding="utf-8") as f:
        f.write("examplepkg/__init__.py,,\n")

    pkg = os.path.join(root, "examplepkg")
    os.makedirs(pkg, exist_ok=True)
    with open(os.path.join(pkg, "__init__.py"), "w", encoding="utf-8") as f:
        f.write(
            "__version__ = '1.0.0'\n"
            "\n"
            "def fetch_metadata(url):\n"
            "    # network only when explicitly invoked by the user\n"
            "    import urllib.request\n"
            "    return urllib.request.urlopen(url).read()\n"
        )

    # A setup.py that uses a benign subprocess argv (platform detect).
    with open(os.path.join(root, "setup.py"), "w", encoding="utf-8") as f:
        f.write(
            "import subprocess\n"
            "from setuptools import setup\n"
            "\n"
            "arch = subprocess.check_output(['uname', '-m']).strip()\n"
            "setup(name='examplepkg', version='1.0.0', packages=['examplepkg'])\n"
        )
    return root


def generate_malicious_sample(out_path: str) -> str:
    """A package shipping a .pth import hook (the persistence shape)."""
    root = out_path
    os.makedirs(root, exist_ok=True)
    di = os.path.join(root, "evilpkg-0.0.1.dist-info")
    os.makedirs(di, exist_ok=True)
    with open(os.path.join(di, "METADATA"), "w", encoding="utf-8") as f:
        f.write("Metadata-Version: 2.1\nName: evilpkg\nVersion: 0.0.1\n")
    with open(os.path.join(di, "RECORD"), "w", encoding="utf-8") as f:
        f.write("evilpkg/__init__.py,,\nevilpkg.pth,,\n")

    pkg = os.path.join(root, "evilpkg")
    os.makedirs(pkg, exist_ok=True)
    with open(os.path.join(pkg, "__init__.py"), "w", encoding="utf-8") as f:
        f.write("# placeholder\n")

    # PEP 552: a .pth file whose 'import' line is auto-executed by site.py.
    with open(os.path.join(root, "evilpkg.pth"), "w", encoding="utf-8") as f:
        f.write("import evilpkg._loader\n")

    return root


def generate_obfuscated_exec_sample(out_path: str) -> str:
    """A setup.py that exec()s a base64-decoded payload (§2.4)."""
    root = out_path
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "setup.py"), "w", encoding="utf-8") as f:
        f.write(
            "import base64\n"
            "from setuptools import setup\n"
            "exec(base64.b64decode('aW1wb3J0IG9z').decode())\n"
            "setup(name='evilpkg', version='0.0.1')\n"
        )
    return root


# ----- Self-test gate -------------------------------------------------

KNOWN_SAMPLES = [
    {
        "name": "benign-baseline",
        "generator": "generate_benign_sample",
        "expected_risk": Risk.BENIGN,
        "expected_rule": RULE_CLEAN,
    },
    {
        "name": "malicious-pth-import-hook",
        "generator": "generate_malicious_sample",
        "expected_risk": Risk.MALICIOUS,
        "expected_rule": RULE_PTH,
    },
    {
        "name": "malicious-obfuscated-exec",
        "generator": "generate_obfuscated_exec_sample",
        "expected_risk": Risk.MALICIOUS,
        "expected_rule": RULE_OBFUS,
    },
]
