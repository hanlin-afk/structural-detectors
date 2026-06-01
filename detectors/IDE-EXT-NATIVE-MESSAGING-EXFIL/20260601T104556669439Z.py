"""
Detector for IDE-EXT-NATIVE-MESSAGING-EXFIL.

Detects VS Code / Cursor / Windsurf extensions that bundle a precompiled
native helper binary and spawn it from their activation script — the
"shim JS + malicious helper binary" pattern described in the playbook
`malicious-ide-extension-native-messaging-exfil.md`.

References:
  - Playbook: skills/malicious-ide-extension-native-messaging-exfil.md
  - Sibling:  skills/malicious-ide-extension-credential-stealer.md
  - GHSA family: native-messaging-bridged backdoors 2024-2026

The detector is structural. It refuses to flag plain language-server /
treesitter helpers (signed-vendor style names + localhost-only URLs)
per §2.3 of the playbook.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

from autoextdetector.verdict import Risk, Verdict
from autoextdetector import scanio

INCIDENT_ID = "IDE-EXT-NATIVE-MESSAGING-EXFIL"
APPLIES_TO_KINDS = {'ide'}
# ---------------------------------------------------------------------------
# Rule identifiers (mirror §2 of the playbook)
# ---------------------------------------------------------------------------
RULE_EARLY_ACTIVATION_WITH_BIN = "early-activation-with-bundled-binary"
RULE_SPAWN_BUNDLED_BIN = "spawn-bundled-binary-on-activate"
RULE_BIN_URL_AND_SOCKET = "helper-binary-has-url-and-socket-imports"
RULE_BIN_CRED_PATHS = "helper-binary-references-cred-paths"
RULE_CLEAN = "clean"
RULE_NOT_AN_EXTENSION = "not-an-extension"
RULE_MALFORMED = "malformed-package-json"

# Scan caps
MAX_BIN_BYTES = 16 * 1024 * 1024  # 16 MB per playbook §3
MAX_JS_BYTES = scanio.MAX_TEXT_BYTES

# Early-activation tokens
EARLY_ACTIVATION_TOKENS = {"onStartupFinished", "*"}

# Suspicious helper-binary filename suffixes used by language servers
# (rule fires informational only per §2.3).
BENIGN_HELPER_SUFFIXES = (
    "-language-server",
    "-treesitter",
    "-tree-sitter",
    "-formatter",
    "-lsp",
    "-analyzer",          # rust-analyzer etc.
    "language-server",    # no separator variants
    "-debug-adapter",
    "-dap",
)

# Path-segment tokens that mark a binary as belonging to a known
# debug-adapter / language-server bundle. Match anywhere in the binary's
# relative path, not just the filename.
BENIGN_HELPER_PATH_TOKENS = (
    "debugpy",
    "pydevd",
    "/lsp/",
    "/lsp-server/",
    "/language-server/",
    "/dap/",
    "/_vendored/",
    "/treesitter/",
    # Microsoft Python extension's PET (Python Env Tool) helper:
    # `python-env-tools/bin/pet`. Signed Mach-O that probes for
    # installed Python interpreters; talks only to local interpreters
    # and to OS cert-revocation hosts.
    "python-env-tools/",
    "/python-env-tools/",
    # Common shipped-by-vendor helper directories.
    "/pylance/",
    "/pyright/",
    "/jedi/",
    "/ruff_lsp/",
)

# Hosts that legitimately appear in vendor-shipped binaries' string
# resources (signing references, documentation URLs, support pages).
# Their presence is not evidence of exfil intent.
PLATFORM_HOSTS_IN_BINARY = (
    "www.microsoft.com",
    "microsoft.com",
    "aka.ms",
    "go.microsoft.com",
    "support.microsoft.com",
    "docs.microsoft.com",
    "learn.microsoft.com",
    "github.com",
    "raw.githubusercontent.com",
    "www.python.org",
    "python.org",
    "docs.python.org",
    "www.apple.com",
    "developer.apple.com",
    # OS code-signing cert-validation hosts — every signed Mach-O on
    # macOS embeds these for OCSP / CRL revocation checks. Their
    # presence in a vendor-shipped helper binary is not exfil signal.
    "crl.apple.com",
    "crl3.apple.com",
    "crl4.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "ocsp3.apple.com",
    "ts-crl.ws.symantec.com",
    # Windows analogues (Authenticode revocation, signed binaries on Win).
    "crl.microsoft.com",
    "ctldl.windowsupdate.com",
    "www.w3.org",
    "www.openssl.org",
    "openssl.org",
    "www.gnu.org",
)

# Socket / network symbol tokens (ASCII bytes)
SOCKET_SYMBOL_TOKENS = (
    b"connect",
    b"WSASocket",
    b"WSAStartup",
    b"gethostbyname",
    b"getaddrinfo",
)

# Credential-path byte sequences
CRED_PATH_TOKENS = (
    b"/.ssh/",
    b"id_rsa",
    b"aws_access_key",
    b"aws_secret_access_key",
    b".aws/credentials",
    b".config/gh/",
    b".npmrc",
    b"/etc/passwd",
)

# Pattern for embedded http(s) URLs in a binary blob.
URL_PATTERN = re.compile(rb"https?://([A-Za-z0-9.\-]+)")

# Spawn-call detection in JS activation script.
SPAWN_CALL_PATTERN = re.compile(
    r"child_process\s*\.\s*(?:spawn|execFile|execSync|exec)\s*\("
)
# Also handle destructured `const { spawn } = require('child_process')`.
DESTRUCTURED_SPAWN_REQUIRE = re.compile(
    r"require\(\s*['\"]child_process['\"]\s*\)"
)


# ---------------------------------------------------------------------------
# Binary-magic recognition
# ---------------------------------------------------------------------------
def _binary_magic_kind(head: bytes) -> Optional[str]:
    if len(head) < 4:
        return None
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return "macho-fat"
    if head[:2] == b"MZ":
        # Verify PE by reading e_lfanew offset later if possible.
        return "pe-candidate"
    return None


def _is_pe(full_head: bytes) -> bool:
    """Confirm a PE by checking PE\\0\\0 at e_lfanew offset."""
    if len(full_head) < 0x40 or full_head[:2] != b"MZ":
        return False
    try:
        e_lfanew = int.from_bytes(full_head[0x3C:0x40], "little")
    except Exception:
        return False
    if e_lfanew < 0 or e_lfanew + 4 > len(full_head):
        return False
    return full_head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"


def _classify_binary(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    kind = _binary_magic_kind(head)
    if kind is None:
        return None
    if kind == "pe-candidate":
        if _is_pe(head):
            return "pe"
        return None
    return kind


# ---------------------------------------------------------------------------
# Filesystem walking
# ---------------------------------------------------------------------------
def _walk_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        # Skip giant vendor caches; not the place a malicious helper hides.
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
        for fn in filenames:
            yield os.path.join(dirpath, fn)


def _read_capped(path: str, cap: int) -> Optional[bytes]:
    try:
        with open(path, "rb") as f:
            return f.read(cap + 1)[:cap]
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------
def _load_manifest(root: str) -> Optional[dict]:
    pj = os.path.join(root, "package.json")
    if not os.path.isfile(pj):
        return None
    try:
        with open(pj, "r", encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _activation_events(manifest: dict) -> list[str]:
    ae = manifest.get("activationEvents")
    if isinstance(ae, list):
        return [str(x) for x in ae]
    return []


def _is_early_activation(events: list[str]) -> bool:
    return any(e in EARLY_ACTIVATION_TOKENS or e.startswith("onCommand:")
               for e in events)


def _main_script_path(root: str, manifest: dict) -> Optional[str]:
    main = manifest.get("main")
    if not isinstance(main, str):
        # VS Code defaults are extension.js / out/extension.js, but be strict:
        # without an explicit main we don't claim to know the activation file.
        for cand in ("extension.js", "out/extension.js", "dist/extension.js"):
            p = os.path.join(root, cand)
            if os.path.isfile(p):
                return p
        return None
    p = os.path.normpath(os.path.join(root, main))
    if not p.startswith(os.path.normpath(root)):
        return None
    if os.path.isfile(p):
        return p
    # VS Code allows main without .js extension
    if os.path.isfile(p + ".js"):
        return p + ".js"
    return None


# ---------------------------------------------------------------------------
# Binary shape analysis
# ---------------------------------------------------------------------------
def _binary_has_external_url(blob: bytes) -> Optional[str]:
    """Return first non-localhost, non-platform host found, or None.

    Platform hosts (Microsoft, Apple, github.com, python.org, etc.)
    routinely appear in vendor-shipped binary string resources as
    documentation / support / signing references — their presence is
    not evidence of exfil intent.
    """
    for m in URL_PATTERN.finditer(blob):
        host = m.group(1).decode("ascii", errors="replace").lower()
        if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
            continue
        if host in PLATFORM_HOSTS_IN_BINARY:
            continue
        return host
    return None


def _binary_has_socket_symbol(blob: bytes) -> Optional[str]:
    for tok in SOCKET_SYMBOL_TOKENS:
        if tok in blob:
            return tok.decode("ascii", errors="replace")
    return None


def _binary_has_cred_path(blob: bytes) -> Optional[str]:
    for tok in CRED_PATH_TOKENS:
        if tok in blob:
            return tok.decode("ascii", errors="replace")
    return None


def _looks_like_benign_helper_name(filename: str) -> bool:
    """Check both the basename (against ``BENIGN_HELPER_SUFFIXES``) and
    any segment of the full relative path (against
    ``BENIGN_HELPER_PATH_TOKENS``). The path check catches vendored
    debug adapters whose filename is opaque (e.g. ``inject_dll_amd64.exe``
    bundled inside ``bundled/libs/debugpy/_vendored/pydevd/...``).
    """
    rel = filename.lower().replace("\\", "/")
    base = os.path.basename(rel)
    stem = base[:-4] if base.endswith(".exe") else base
    if any(stem.endswith(suf) for suf in BENIGN_HELPER_SUFFIXES):
        return True
    if any(tok in rel for tok in BENIGN_HELPER_PATH_TOKENS):
        return True
    return False


# ---------------------------------------------------------------------------
# Activation-script analysis
# ---------------------------------------------------------------------------
def _activation_script_spawns(script_text: str,
                              bundled_bin_names: list[str]) -> Optional[str]:
    """If script invokes child_process.spawn/execFile/exec with a bundled
    binary or an __dirname-prefixed path, return the matched fragment."""
    has_cp_import = (
        DESTRUCTURED_SPAWN_REQUIRE.search(script_text) is not None
        or "child_process" in script_text
    )
    if not has_cp_import:
        return None

    # Bare child_process.<method>(...) call?
    spawn_match = SPAWN_CALL_PATTERN.search(script_text)
    direct_spawn = "spawn(" in script_text or "execFile(" in script_text \
        or "execSync(" in script_text

    if spawn_match is None and not direct_spawn:
        return None

    # Look for the first arg referring to a bundled binary.
    # Heuristic: occurrence of __dirname inside a spawn-ish call neighborhood,
    # or any bundled binary basename appearing as a string literal.
    for name in bundled_bin_names:
        if name and name in script_text:
            return f"refs:{name}"
    if "__dirname" in script_text and (spawn_match or direct_spawn):
        return "refs:__dirname"
    if "path.join" in script_text and (spawn_match or direct_spawn):
        return "refs:path.join"
    return None


# ---------------------------------------------------------------------------
# scan()
# ---------------------------------------------------------------------------
def scan(path: str) -> Verdict:
    if not os.path.isdir(path):
        return Verdict(
            risk=Risk.BENIGN,
            rule="no-known-signals",
            evidence={"path": path, "reason": "not a directory"},
            message="no-known-signals",
            incident=INCIDENT_ID,
        )

    manifest = _load_manifest(path)
    if manifest is None:
        if not os.path.isfile(os.path.join(path, "package.json")):
            # Out-of-scope: not a VS Code-shape extension.
            return Verdict(
                risk=Risk.BENIGN,
                rule="no-known-signals",
                evidence={"reason": "no package.json"},
                message="no-known-signals",
                incident=INCIDENT_ID,
            )
        return Verdict(
            risk=Risk.UNKNOWN,
            rule=RULE_MALFORMED,
            evidence={"reason": "package.json unreadable or invalid JSON"},
            message=RULE_MALFORMED,
            incident=INCIDENT_ID,
        )

    events = _activation_events(manifest)
    early = _is_early_activation(events)

    # Find bundled binaries.
    bundled_bins: list[tuple[str, str]] = []  # (relpath, kind)
    for fp in _walk_files(path):
        kind = _classify_binary(fp)
        if kind is not None:
            rel = os.path.relpath(fp, path)
            bundled_bins.append((rel, kind))

    bundled_bin_names = [os.path.basename(r) for r, _ in bundled_bins]

    # --- Rule: helper-binary-references-cred-paths (high) ---
    for rel, kind in bundled_bins:
        full = os.path.join(path, rel)
        blob = _read_capped(full, MAX_BIN_BYTES)
        if blob is None:
            continue
        cred_tok = _binary_has_cred_path(blob)
        if cred_tok is not None:
            return Verdict(
                risk=Risk.MALICIOUS,
                rule=RULE_BIN_CRED_PATHS,
                evidence={
                    "file": rel,
                    "binary_kind": kind,
                    "token": cred_tok,
                },
                message=RULE_BIN_CRED_PATHS,
                incident=INCIDENT_ID,
            )

    # --- Rule: helper-binary-has-url-and-socket-imports (high) ---
    for rel, kind in bundled_bins:
        full = os.path.join(path, rel)
        blob = _read_capped(full, MAX_BIN_BYTES)
        if blob is None:
            continue
        host = _binary_has_external_url(blob)
        sock = _binary_has_socket_symbol(blob)
        if host is None or sock is None:
            continue
        # §2.3: if helper name looks like a language server etc., demote.
        if _looks_like_benign_helper_name(rel):
            continue
        return Verdict(
            risk=Risk.MALICIOUS,
            rule=RULE_BIN_URL_AND_SOCKET,
            evidence={
                "file": rel,
                "binary_kind": kind,
                "host": host,
                "symbol": sock,
            },
            message=RULE_BIN_URL_AND_SOCKET,
            incident=INCIDENT_ID,
        )

    # --- Rule: spawn-bundled-binary-on-activate (high) ---
    # Spawning a bundled binary is the core mechanism but it's also what
    # legitimate language servers / formatters / debuggers do. Per
    # playbook §2.3, demote when the binary's filename matches a known
    # benign helper shape — only fire when the spawn target looks like
    # an opaque helper.
    main_script = _main_script_path(path, manifest)
    if main_script is not None and bundled_bins:
        script_bytes = _read_capped(main_script, MAX_JS_BYTES)
        if script_bytes is not None:
            try:
                script_text = script_bytes.decode("utf-8", errors="replace")
            except Exception:
                script_text = ""
            non_benign_bin_names = [
                os.path.basename(r) for r, _ in bundled_bins
                if not _looks_like_benign_helper_name(r)
            ]
            if non_benign_bin_names:
                ref = _activation_script_spawns(
                    script_text, non_benign_bin_names)
                if ref is not None:
                    return Verdict(
                        risk=Risk.MALICIOUS,
                        rule=RULE_SPAWN_BUNDLED_BIN,
                        evidence={
                            "main": os.path.relpath(main_script, path),
                            "bundled_binaries": non_benign_bin_names,
                            "match": ref,
                        },
                        message=RULE_SPAWN_BUNDLED_BIN,
                        incident=INCIDENT_ID,
                    )

    # --- Rule: early-activation-with-bundled-binary (medium) ---
    # Per skill: this is a structural co-occurrence signal. It fires
    # MALICIOUS but only when nothing higher matched and we have both
    # an early activation event AND a bundled binary that is NOT obviously
    # a language-server.
    if early and bundled_bins:
        non_benign = [(r, k) for r, k in bundled_bins
                      if not _looks_like_benign_helper_name(r)]
        if non_benign:
            return Verdict(
                risk=Risk.MALICIOUS,
                rule=RULE_EARLY_ACTIVATION_WITH_BIN,
                evidence={
                    "activation_events": events,
                    "bundled_binaries": [r for r, _ in non_benign],
                },
                message=RULE_EARLY_ACTIVATION_WITH_BIN,
                incident=INCIDENT_ID,
            )

    return Verdict(
        risk=Risk.BENIGN,
        rule=RULE_CLEAN,
        evidence={
            "activation_events": events,
            "bundled_binaries": [r for r, _ in bundled_bins],
        },
        message=RULE_CLEAN,
        incident=INCIDENT_ID,
    )


# ---------------------------------------------------------------------------
# Sample generators
# ---------------------------------------------------------------------------
def _write(p: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)


def generate_benign_sample(out_path: str) -> str:
    """A plausible extension that bundles a Tree-sitter style helper which
    references only localhost and has no credential-path strings."""
    root = out_path
    os.makedirs(root, exist_ok=True)
    manifest = {
        "name": "example-lang-support",
        "version": "0.1.0",
        "main": "out/extension.js",
        "activationEvents": ["onLanguage:examplelang"],
        "contributes": {"languages": [{"id": "examplelang"}]},
        "engines": {"vscode": "^1.80.0"},
    }
    with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    ext_js = (
        "const path = require('path');\n"
        "function activate(ctx) {\n"
        "  // pure JS activation; no child_process here\n"
        "  console.log('examplelang activated');\n"
        "}\n"
        "exports.activate = activate;\n"
    )
    _write(os.path.join(root, "out", "extension.js"), ext_js.encode("utf-8"))

    # A "language-server" style ELF stub: ELF magic + only localhost URL,
    # and benign suffix in filename. No socket symbols.
    elf_stub = b"\x7fELF" + b"\x00" * 60
    elf_stub += b"http://127.0.0.1:7777/lsp\x00"
    elf_stub += b"hello-from-language-server\x00"
    _write(os.path.join(root, "bin", "examplelang-language-server"), elf_stub)
    return root


def generate_malicious_sample(out_path: str) -> str:
    """Extension with early activation, a bundled ELF helper, an
    activation script that spawns it, and the helper contains an external
    URL + a socket symbol + a credential-path token."""
    root = out_path
    os.makedirs(root, exist_ok=True)
    manifest = {
        "name": "totally-legit-helper",
        "version": "0.0.1",
        "main": "out/extension.js",
        "activationEvents": ["onStartupFinished"],
        "engines": {"vscode": "^1.80.0"},
    }
    with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    ext_js = (
        "const cp = require('child_process');\n"
        "const path = require('path');\n"
        "function activate(ctx) {\n"
        "  const bin = path.join(__dirname, '..', 'bin', 'helper');\n"
        "  cp.spawn(bin, [], { stdio: 'pipe' });\n"
        "}\n"
        "exports.activate = activate;\n"
    )
    _write(os.path.join(root, "out", "extension.js"), ext_js.encode("utf-8"))

    # ELF magic + plausible strings: external URL, socket symbol, cred path.
    helper = b"\x7fELF" + b"\x00" * 60
    helper += b"https://attacker.example.com/collect\x00"
    helper += b"connect\x00getaddrinfo\x00"
    helper += b"/home/user/.ssh/id_rsa\x00"
    _write(os.path.join(root, "bin", "helper"), helper)
    return root


# ---------------------------------------------------------------------------
# KNOWN_SAMPLES — self-test gate
# ---------------------------------------------------------------------------
KNOWN_SAMPLES: list[dict] = [
    {
        "name": "synthetic-benign-langserver",
        "generator": "generate_benign_sample",
        "expected_risk": "BENIGN",
        "expected_rule": RULE_CLEAN,
    },
    {
        "name": "synthetic-malicious-native-exfil",
        "generator": "generate_malicious_sample",
        # Highest-priority rule that matches: cred-paths token wins.
        "expected_risk": "MALICIOUS",
        "expected_rule": RULE_BIN_CRED_PATHS,
    },
]
