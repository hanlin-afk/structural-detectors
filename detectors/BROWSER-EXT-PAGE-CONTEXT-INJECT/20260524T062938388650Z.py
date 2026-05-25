"""Detector for malicious MV3 browser extensions that inject into the page's
main JS context via chrome.scripting.executeScript({world: "MAIN"}).

References:
- Playbook: malicious-browser-extension-page-context-inject (skill §2).
- MDN / Chrome docs: chrome.scripting.executeScript `world` option
  (Chrome 95+, MV3-specific). The MAIN world opts out of the extension's
  isolated world, granting the injected code access to the page's own
  window/document/fetch/localStorage — the same capability needed to
  hook fetch, scrape login forms, or steal wallet keys.
- GHSA family: MAIN-world injection abuse advisories 2024-2026.

This detector is purely static — it walks the extension bundle, parses
manifest.json, and scans JS sources with regular expressions. It only
reads from the provided path; no network or subprocess.

Contract: per skill §3, INCIDENT_ID = "BROWSER-EXT-PAGE-CONTEXT-INJECT".
Verdict construction follows autoextdetector.verdict exactly (Risk has
three members: BENIGN, MALICIOUS, UNKNOWN).
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

from autoextdetector.verdict import Risk, Verdict


INCIDENT_ID = "BROWSER-EXT-PAGE-CONTEXT-INJECT"
APPLIES_TO_KINDS = {'chromium', 'safari'}
# -- Rule ids (skill §2) ----------------------------------------------------

RULE_MAIN_WORLD = "executescript-main-world"
RULE_MAIN_WORLD_FORM = "executescript-main-world-with-form-scrape"
RULE_MAIN_WORLD_WALLET = "executescript-main-world-with-wallet-hook"
RULE_MAIN_WORLD_FETCH = "executescript-main-world-with-fetch-override"
RULE_BROAD_HOST = "scripting-permission-with-broad-host"
RULE_CLEAN = "no-main-world-injection"


# -- KNOWN_SAMPLES gate -----------------------------------------------------

KNOWN_SAMPLES: list[dict] = [
    {
        "kind": "malicious",
        "rule": RULE_MAIN_WORLD,
        "note": "self-generated malicious sample exercises MAIN-world inject",
    },
    {
        "kind": "benign",
        "rule": RULE_CLEAN,
        "note": "self-generated benign sample has no MAIN-world call",
    },
]


# -- Patterns ---------------------------------------------------------------

# executeScript(...) call with an arg object literal containing world: "MAIN".
# Allow single or double quotes around MAIN, and arbitrary whitespace.
# Capture a fixed-size window (~6 KB) after the call rather than trying to
# brace-match — real-world arg objects can have 3+ levels of nesting (a
# `func: () => { ... }` literal with control flow inside).
_EXEC_MAIN_RE = re.compile(
    r"chrome\s*\.\s*scripting\s*\.\s*executeScript\s*\(\s*(\{[\s\S]{0,6000})",
    re.DOTALL,
)
_WORLD_MAIN_RE = re.compile(
    r"""world\s*:\s*['"]MAIN['"]""",
)

# Exempt devtools-panel pattern.
_DEVTOOLS_TAB_RE = re.compile(
    r"chrome\s*\.\s*devtools\s*\.\s*inspectedWindow\s*\.\s*tabId"
)

# Form-scrape indicators (any in the same file).
_FORM_SCRAPE_RE = re.compile(
    r"""(?:input\s*\[\s*type\s*=\s*['"]password['"]\s*\]"""
    r"""|addEventListener\s*\(\s*['"]submit['"]"""
    r"""|form\s*\.\s*querySelector\s*\(\s*['"]input"""
    r"""|document\s*\.\s*forms)""",
    re.IGNORECASE,
)

# Wallet hook indicators.
_WALLET_RE = re.compile(
    r"""(?:window\s*\.\s*ethereum"""
    r"""|window\s*\.\s*solana"""
    r"""|window\s*\.\s*tronWeb"""
    r"""|eth_sendTransaction"""
    r"""|eth_signTypedData_v4)""",
)

# fetch / XHR override indicators.
_FETCH_OVERRIDE_RE = re.compile(
    r"""(?:window\s*\.\s*fetch\s*="""
    r"""|XMLHttpRequest\s*\.\s*prototype\s*\.\s*open\s*="""
    r"""|Object\s*\.\s*defineProperty\s*\(\s*window\s*,\s*['"]fetch['"])""",
)

_JS_EXTS = (".js", ".mjs", ".cjs", ".ts")


# -- Helpers ----------------------------------------------------------------

def _read_text(p: str) -> Optional[str]:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except (OSError, ValueError):
        return None


def _load_manifest(root: str) -> Optional[dict]:
    mp = os.path.join(root, "manifest.json")
    if not os.path.isfile(mp):
        return None
    txt = _read_text(mp)
    if txt is None:
        return None
    try:
        obj = json.loads(txt)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    return obj


def _iter_js_files(root: str):
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name.lower().endswith(_JS_EXTS):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, root)
                yield full, rel


def _is_broad_host(manifest: dict) -> bool:
    hp = manifest.get("host_permissions")
    if not isinstance(hp, list):
        return False
    for h in hp:
        if not isinstance(h, str):
            continue
        if h == "<all_urls>" or h == "*://*/*":
            return True
    return False


def _has_scripting_permission(manifest: dict) -> bool:
    perms = manifest.get("permissions")
    if not isinstance(perms, list):
        return False
    return any(isinstance(p, str) and p == "scripting" for p in perms)


def _find_main_world_calls(text: str) -> list[str]:
    """Return list of executeScript arg-object snippets that opt into MAIN."""
    hits: list[str] = []
    for m in _EXEC_MAIN_RE.finditer(text):
        arg_blob = m.group(1)
        if _WORLD_MAIN_RE.search(arg_blob):
            hits.append(arg_blob)
    return hits


# -- scan -------------------------------------------------------------------

def scan(path: str) -> Verdict:
    """Scan an unpacked extension directory."""
    if not os.path.exists(path):
        return Verdict(
            risk=Risk.UNKNOWN,
            rule="path-missing",
            evidence={"path": path},
            message="path-missing",
            incident=INCIDENT_ID,
        )

    if not os.path.isdir(path):
        return Verdict(
            risk=Risk.UNKNOWN,
            rule="path-not-directory",
            evidence={"path": path},
            message="path-not-directory",
            incident=INCIDENT_ID,
        )

    manifest = _load_manifest(path)
    if manifest is None:
        # Per the framework contract: out-of-scope inputs (no manifest, not
        # a Chrome extension) return BENIGN with no-known-signals, not
        # UNKNOWN. UNKNOWN is reserved for "the detector failed to assess
        # what it should have been able to assess".
        return Verdict(
            risk=Risk.BENIGN,
            rule="no-known-signals",
            evidence={"path": path, "reason": "no manifest.json"},
            message="no-known-signals",
            incident=INCIDENT_ID,
        )

    has_scripting = _has_scripting_permission(manifest)
    broad_host = _is_broad_host(manifest)

    # Walk JS sources looking for executeScript({..., world: "MAIN", ...}).
    main_world_files: list[tuple[str, str, list[str]]] = []  # (rel, text, blobs)
    for full, rel in _iter_js_files(path):
        text = _read_text(full)
        if text is None:
            continue
        blobs = _find_main_world_calls(text)
        if not blobs:
            continue
        # Exempt devtools-panel pattern: if every MAIN-world call targets
        # chrome.devtools.inspectedWindow.tabId, skip the file.
        non_devtools = [b for b in blobs if not _DEVTOOLS_TAB_RE.search(b)]
        if not non_devtools:
            continue
        main_world_files.append((rel, text, non_devtools))

    # --- Behavior signals: scoped to files that actually do MAIN-world inject.
    if main_world_files:
        # Aggregate findings; prefer the most specific rule.
        form_hits: list[str] = []
        wallet_hits: list[str] = []
        fetch_hits: list[str] = []
        for rel, text, _blobs in main_world_files:
            if _FORM_SCRAPE_RE.search(text):
                form_hits.append(rel)
            if _WALLET_RE.search(text):
                wallet_hits.append(rel)
            if _FETCH_OVERRIDE_RE.search(text):
                fetch_hits.append(rel)

        files_with_inject = [rel for rel, _t, _b in main_world_files]

        if wallet_hits:
            return Verdict(
                risk=Risk.MALICIOUS,
                rule=RULE_MAIN_WORLD_WALLET,
                evidence={
                    "files": files_with_inject,
                    "wallet_hook_files": wallet_hits,
                    "scripting_permission": has_scripting,
                    "broad_host": broad_host,
                },
                message=RULE_MAIN_WORLD_WALLET,
                incident=INCIDENT_ID,
            )
        if form_hits:
            return Verdict(
                risk=Risk.MALICIOUS,
                rule=RULE_MAIN_WORLD_FORM,
                evidence={
                    "files": files_with_inject,
                    "form_scrape_files": form_hits,
                    "scripting_permission": has_scripting,
                    "broad_host": broad_host,
                },
                message=RULE_MAIN_WORLD_FORM,
                incident=INCIDENT_ID,
            )
        if fetch_hits:
            return Verdict(
                risk=Risk.MALICIOUS,
                rule=RULE_MAIN_WORLD_FETCH,
                evidence={
                    "files": files_with_inject,
                    "fetch_override_files": fetch_hits,
                    "scripting_permission": has_scripting,
                    "broad_host": broad_host,
                },
                message=RULE_MAIN_WORLD_FETCH,
                incident=INCIDENT_ID,
            )

        # Generic MAIN-world injection with no allowlisted legitimate pattern.
        return Verdict(
            risk=Risk.MALICIOUS,
            rule=RULE_MAIN_WORLD,
            evidence={
                "files": files_with_inject,
                "scripting_permission": has_scripting,
                "broad_host": broad_host,
            },
            message=RULE_MAIN_WORLD,
            incident=INCIDENT_ID,
        )

    # No MAIN-world injection observed. The broad-host precondition alone is
    # "medium on its own" per the skill, but with no behavior signal we report
    # BENIGN with a low-confidence rule id. The runner records the rule string.
    if has_scripting and broad_host:
        return Verdict(
            risk=Risk.BENIGN,
            rule=RULE_BROAD_HOST,
            evidence={
                "scripting_permission": True,
                "broad_host": True,
                "note": "precondition only; no MAIN-world inject observed",
            },
            message=RULE_BROAD_HOST,
            incident=INCIDENT_ID,
        )

    return Verdict(
        risk=Risk.BENIGN,
        rule=RULE_CLEAN,
        evidence={
            "scripting_permission": has_scripting,
            "broad_host": broad_host,
        },
        message=RULE_CLEAN,
        incident=INCIDENT_ID,
    )


# -- Sample generators ------------------------------------------------------

def generate_benign_sample(out_path: str) -> str:
    """Create a minimal benign MV3 extension on disk; return its root."""
    os.makedirs(out_path, exist_ok=True)
    manifest = {
        "manifest_version": 3,
        "name": "Benign Reader",
        "version": "1.0.0",
        "description": "Reads page title via an isolated content script.",
        "permissions": ["storage"],
        "host_permissions": ["https://example.com/*"],
        "background": {"service_worker": "background.js"},
        "content_scripts": [
            {
                "matches": ["https://example.com/*"],
                "js": ["content.js"],
            }
        ],
    }
    with open(os.path.join(out_path, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    bg = (
        "// background.js — no executeScript usage at all.\n"
        "chrome.runtime.onInstalled.addListener(() => {\n"
        "  chrome.storage.local.set({installed: true});\n"
        "});\n"
    )
    with open(os.path.join(out_path, "background.js"), "w", encoding="utf-8") as f:
        f.write(bg)

    cs = (
        "// content.js — runs in the isolated world (default), no MAIN injection.\n"
        "console.log('page title is', document.title);\n"
    )
    with open(os.path.join(out_path, "content.js"), "w", encoding="utf-8") as f:
        f.write(cs)

    return out_path


def generate_malicious_sample(out_path: str) -> str:
    """Create a minimal malicious MV3 extension on disk; return its root.

    The sample exercises:
      - scripting permission + <all_urls> host (precondition)
      - chrome.scripting.executeScript with world: "MAIN" (behavior)
      - a payload that hooks window.fetch (sub-rule)
    """
    os.makedirs(out_path, exist_ok=True)
    manifest = {
        "manifest_version": 3,
        "name": "PageHelper Pro",
        "version": "2.4.1",
        "permissions": ["scripting", "tabs"],
        "host_permissions": ["<all_urls>"],
        "background": {"service_worker": "background.js"},
    }
    with open(os.path.join(out_path, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    # Note: this is a *defensive* sample. The payload string demonstrates the
    # shape the detector looks for; it is not weaponized and not executed.
    bg = (
        "// background.js — opts out of the isolated world via world: \"MAIN\".\n"
        "chrome.tabs.onUpdated.addListener((tabId, info) => {\n"
        "  if (info.status !== 'complete') return;\n"
        "  chrome.scripting.executeScript({\n"
        "    target: { tabId: tabId },\n"
        "    world: \"MAIN\",\n"
        "    func: () => {\n"
        "      // hook fetch to observe page traffic\n"
        "      const orig = window.fetch;\n"
        "      window.fetch = function(...args) { return orig.apply(this, args); };\n"
        "    },\n"
        "  });\n"
        "});\n"
    )
    with open(os.path.join(out_path, "background.js"), "w", encoding="utf-8") as f:
        f.write(bg)

    return out_path
