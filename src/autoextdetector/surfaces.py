"""Installed-extension enumerator across IDE and browser surfaces.

The detector is folder-shape-agnostic; this module is the only thing that
knows *where* extensions live on a given host. Adding a new surface (a new
IDE fork, a new browser) is one entry in ``SURFACES`` and nothing else
changes downstream.

macOS + Linux paths are populated. Windows is sketched but unverified —
add as needed.
"""

from __future__ import annotations

import json
import os
import platform
import sys
from dataclasses import dataclass
from glob import glob
from typing import Iterable, Optional


@dataclass(frozen=True)
class Installation:
    surface: str           # "vscode" | "cursor" | "chrome" | ...
    ext_id: str            # publisher.name (IDE) or extension hash id (browser)
    version: str           # may be "" if unknown
    path: str              # directory to scan
    manifest_kind: str     # "package.json" | "manifest.json" | "unknown"


# --- per-surface roots ---------------------------------------------------

def _home() -> str:
    return os.path.expanduser("~")


def _ide_roots() -> list[tuple[str, str]]:
    h = _home()
    # (surface, extensions-root); all IDEs in this family use the same
    # ``<root>/<publisher>.<name>-<version>/`` layout.
    return [
        ("vscode",    os.path.join(h, ".vscode", "extensions")),
        ("vscode-insiders", os.path.join(h, ".vscode-insiders", "extensions")),
        ("cursor",    os.path.join(h, ".cursor", "extensions")),
        ("windsurf",  os.path.join(h, ".windsurf", "extensions")),
        ("vscodium",  os.path.join(h, ".vscode-oss", "extensions")),
    ]


def _chromium_profile_roots() -> list[tuple[str, str]]:
    """Per-OS Chromium-family user-data dirs. Yields (surface, user_data_root)."""
    h = _home()
    s = platform.system()
    if s == "Darwin":
        base = os.path.join(h, "Library", "Application Support")
        return [
            ("chrome",  os.path.join(base, "Google", "Chrome")),
            ("edge",    os.path.join(base, "Microsoft Edge")),
            ("brave",   os.path.join(base, "BraveSoftware", "Brave-Browser")),
            ("arc",     os.path.join(base, "Arc", "User Data")),
            ("opera",   os.path.join(base, "com.operasoftware.Opera")),
        ]
    if s == "Linux":
        cfg = os.path.join(h, ".config")
        return [
            ("chrome",  os.path.join(cfg, "google-chrome")),
            ("chromium", os.path.join(cfg, "chromium")),
            ("edge",    os.path.join(cfg, "microsoft-edge")),
            ("brave",   os.path.join(cfg, "BraveSoftware", "Brave-Browser")),
            ("opera",   os.path.join(cfg, "opera")),
        ]
    if s == "Windows":
        local = os.environ.get("LOCALAPPDATA") or os.path.join(h, "AppData", "Local")
        return [
            ("chrome",  os.path.join(local, "Google", "Chrome", "User Data")),
            ("edge",    os.path.join(local, "Microsoft", "Edge", "User Data")),
            ("brave",   os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")),
        ]
    return []


def _firefox_profile_roots() -> list[str]:
    h = _home()
    s = platform.system()
    if s == "Darwin":
        return [os.path.join(h, "Library", "Application Support", "Firefox", "Profiles")]
    if s == "Linux":
        return [os.path.join(h, ".mozilla", "firefox")]
    if s == "Windows":
        appdata = os.environ.get("APPDATA") or os.path.join(h, "AppData", "Roaming")
        return [os.path.join(appdata, "Mozilla", "Firefox", "Profiles")]
    return []


# --- per-surface walkers -------------------------------------------------

def _walk_ide(surface: str, root: str) -> Iterable[Installation]:
    if not os.path.isdir(root):
        return
    for entry in sorted(os.listdir(root)):
        full = os.path.join(root, entry)
        if not os.path.isdir(full):
            continue
        # Directory name: ``<publisher>.<name>-<version>``. Version is
        # whatever follows the *last* dash that's followed by a digit;
        # extension names contain dashes too so the naive split is wrong.
        ext_id, version = _split_ide_dir(entry)
        pkg = os.path.join(full, "package.json")
        if os.path.isfile(pkg):
            try:
                with open(pkg, "rb") as f:
                    m = json.loads(f.read().decode("utf-8", "replace"))
                pub = (m.get("publisher") or "").strip()
                name = (m.get("name") or "").strip()
                if pub and name:
                    ext_id = f"{pub}.{name}"
                if m.get("version"):
                    version = str(m["version"])
            except (OSError, json.JSONDecodeError):
                pass
        yield Installation(surface=surface, ext_id=ext_id, version=version,
                           path=full, manifest_kind="package.json")


def _split_ide_dir(entry: str) -> tuple[str, str]:
    # Find the last ``-<digit>`` boundary; everything left of it is the id,
    # the rest (minus the dash) is the version. Falls back to ("", "") if
    # the directory name doesn't follow the convention.
    for i in range(len(entry) - 1, 0, -1):
        if entry[i - 1] == "-" and entry[i].isdigit():
            return entry[:i - 1], entry[i:]
    return entry, ""


def _walk_chromium(surface: str, user_data_root: str) -> Iterable[Installation]:
    if not os.path.isdir(user_data_root):
        return
    # Profiles: ``Default``, ``Profile 1``, ``Profile 2``, ...
    for profile in sorted(os.listdir(user_data_root)):
        ext_root = os.path.join(user_data_root, profile, "Extensions")
        if not os.path.isdir(ext_root):
            continue
        for ext_id in sorted(os.listdir(ext_root)):
            ext_dir = os.path.join(ext_root, ext_id)
            if not os.path.isdir(ext_dir):
                continue
            # Each extension dir contains version-named subdirs.
            for version in sorted(os.listdir(ext_dir)):
                vdir = os.path.join(ext_dir, version)
                if not os.path.isdir(vdir):
                    continue
                manifest_path = os.path.join(vdir, "manifest.json")
                kind = "manifest.json" if os.path.isfile(manifest_path) else "unknown"
                yield Installation(
                    surface=f"{surface}:{profile}",
                    ext_id=ext_id,
                    version=version,
                    path=vdir,
                    manifest_kind=kind,
                )


def _walk_firefox(profiles_root: str) -> Iterable[Installation]:
    if not os.path.isdir(profiles_root):
        return
    for profile in sorted(os.listdir(profiles_root)):
        pdir = os.path.join(profiles_root, profile)
        ext_dir = os.path.join(pdir, "extensions")
        if not os.path.isdir(ext_dir):
            continue
        # Firefox: each extension is an .xpi file (zip) or an unpacked dir.
        for entry in sorted(os.listdir(ext_dir)):
            full = os.path.join(ext_dir, entry)
            ext_id = entry[:-4] if entry.endswith(".xpi") else entry
            yield Installation(
                surface=f"firefox:{profile}",
                ext_id=ext_id,
                version="",
                path=full,
                manifest_kind="manifest.json",
            )


# --- public API ----------------------------------------------------------

def enumerate_all() -> list[Installation]:
    out: list[Installation] = []
    for surface, root in _ide_roots():
        out.extend(_walk_ide(surface, root))
    for surface, root in _chromium_profile_roots():
        out.extend(_walk_chromium(surface, root))
    for root in _firefox_profile_roots():
        out.extend(_walk_firefox(root))
    return out


def enumerate_surface(surface_prefix: str) -> list[Installation]:
    return [i for i in enumerate_all()
            if i.surface == surface_prefix or i.surface.startswith(f"{surface_prefix}:")]
