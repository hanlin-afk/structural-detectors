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
import re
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


@dataclass(frozen=True)
class SurfaceProbe:
    """Result of probing one well-known root for installed extensions."""
    surface: str           # "vscode", "chrome", "firefox", ...
    kind: str              # "ide" | "chromium" | "firefox"
    root: str              # the directory we checked
    exists: bool           # whether the root was on disk at all
    installations: tuple[Installation, ...] = ()


# --- per-surface roots ---------------------------------------------------

def _home() -> str:
    return os.path.expanduser("~")


def _ide_roots() -> list[tuple[str, str]]:
    h = _home()
    # (surface, extensions-root); all IDEs in this family use the same
    # ``<root>/<publisher>.<name>-<version>/`` layout.
    return [
        ("vscode",            os.path.join(h, ".vscode", "extensions")),
        ("vscode-insiders",   os.path.join(h, ".vscode-insiders", "extensions")),
        ("vscode-server",     os.path.join(h, ".vscode-server", "extensions")),
        ("cursor",            os.path.join(h, ".cursor", "extensions")),
        ("cursor-server",     os.path.join(h, ".cursor-server", "extensions")),
        ("windsurf",          os.path.join(h, ".windsurf", "extensions")),
        ("vscodium",          os.path.join(h, ".vscode-oss", "extensions")),
        ("trae",              os.path.join(h, ".trae", "extensions")),
        ("code-server",       os.path.join(h, ".local", "share", "code-server", "extensions")),
        ("openvscode-server", os.path.join(h, ".openvscode-server", "extensions")),
    ]


def _chromium_profile_roots() -> list[tuple[str, str]]:
    """Per-OS Chromium-family user-data dirs. Yields (surface, user_data_root)."""
    h = _home()
    s = platform.system()
    if s == "Darwin":
        base = os.path.join(h, "Library", "Application Support")
        return [
            ("chrome",         os.path.join(base, "Google", "Chrome")),
            ("chrome-beta",    os.path.join(base, "Google", "Chrome Beta")),
            ("chrome-canary",  os.path.join(base, "Google", "Chrome Canary")),
            ("chromium",       os.path.join(base, "Chromium")),
            ("edge",           os.path.join(base, "Microsoft Edge")),
            ("edge-beta",      os.path.join(base, "Microsoft Edge Beta")),
            ("edge-dev",       os.path.join(base, "Microsoft Edge Dev")),
            ("edge-canary",    os.path.join(base, "Microsoft Edge Canary")),
            ("brave",          os.path.join(base, "BraveSoftware", "Brave-Browser")),
            ("brave-beta",     os.path.join(base, "BraveSoftware", "Brave-Browser-Beta")),
            ("brave-nightly",  os.path.join(base, "BraveSoftware", "Brave-Browser-Nightly")),
            ("arc",            os.path.join(base, "Arc", "User Data")),
            ("dia",            os.path.join(base, "Dia")),
            ("opera",          os.path.join(base, "com.operasoftware.Opera")),
            ("opera-gx",       os.path.join(base, "com.operasoftware.OperaGX")),
            ("vivaldi",        os.path.join(base, "Vivaldi")),
            ("yandex",         os.path.join(base, "Yandex", "YandexBrowser")),
            ("whale",          os.path.join(base, "Naver", "Naver Whale")),
            ("duckduckgo",     os.path.join(base, "DuckDuckGo")),
            ("sidekick",       os.path.join(base, "Sidekick")),
            ("comet",          os.path.join(base, "Comet")),
        ]
    if s == "Linux":
        cfg = os.path.join(h, ".config")
        return [
            ("chrome",         os.path.join(cfg, "google-chrome")),
            ("chrome-beta",    os.path.join(cfg, "google-chrome-beta")),
            ("chrome-unstable", os.path.join(cfg, "google-chrome-unstable")),
            ("chromium",       os.path.join(cfg, "chromium")),
            ("edge",           os.path.join(cfg, "microsoft-edge")),
            ("edge-beta",      os.path.join(cfg, "microsoft-edge-beta")),
            ("edge-dev",       os.path.join(cfg, "microsoft-edge-dev")),
            ("brave",          os.path.join(cfg, "BraveSoftware", "Brave-Browser")),
            ("brave-beta",     os.path.join(cfg, "BraveSoftware", "Brave-Browser-Beta")),
            ("brave-nightly",  os.path.join(cfg, "BraveSoftware", "Brave-Browser-Nightly")),
            ("opera",          os.path.join(cfg, "opera")),
            ("opera-beta",     os.path.join(cfg, "opera-beta")),
            ("vivaldi",        os.path.join(cfg, "vivaldi")),
            ("yandex",         os.path.join(cfg, "yandex-browser")),
        ]
    if s == "Windows":
        local = os.environ.get("LOCALAPPDATA") or os.path.join(h, "AppData", "Local")
        return [
            ("chrome",         os.path.join(local, "Google", "Chrome", "User Data")),
            ("chrome-beta",    os.path.join(local, "Google", "Chrome Beta", "User Data")),
            ("chrome-canary",  os.path.join(local, "Google", "Chrome SxS", "User Data")),
            ("chromium",       os.path.join(local, "Chromium", "User Data")),
            ("edge",           os.path.join(local, "Microsoft", "Edge", "User Data")),
            ("edge-beta",      os.path.join(local, "Microsoft", "Edge Beta", "User Data")),
            ("edge-dev",       os.path.join(local, "Microsoft", "Edge Dev", "User Data")),
            ("edge-canary",    os.path.join(local, "Microsoft", "Edge SxS", "User Data")),
            ("brave",          os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")),
            ("brave-beta",     os.path.join(local, "BraveSoftware", "Brave-Browser-Beta", "User Data")),
            ("brave-nightly",  os.path.join(local, "BraveSoftware", "Brave-Browser-Nightly", "User Data")),
            ("vivaldi",        os.path.join(local, "Vivaldi", "User Data")),
            ("yandex",         os.path.join(local, "Yandex", "YandexBrowser", "User Data")),
            ("opera",          os.environ.get("APPDATA", os.path.join(h, "AppData", "Roaming"))
                               + "/Opera Software/Opera Stable"),
        ]
    return []


def _firefox_profile_roots() -> list[tuple[str, str]]:
    """All Gecko-family browsers with the Firefox profile layout."""
    h = _home()
    s = platform.system()
    if s == "Darwin":
        base = os.path.join(h, "Library", "Application Support")
        return [
            ("firefox",     os.path.join(base, "Firefox", "Profiles")),
            ("firefox-dev", os.path.join(base, "Firefox Developer Edition", "Profiles")),
            ("firefox-esr", os.path.join(base, "Firefox ESR", "Profiles")),
            ("librewolf",   os.path.join(base, "LibreWolf", "Profiles")),
            ("waterfox",    os.path.join(base, "Waterfox", "Profiles")),
            ("zen",         os.path.join(base, "zen", "Profiles")),
            ("tor",         "/Applications/Tor Browser.app/Contents/Resources/TorBrowser-Data/Browser"),
        ]
    if s == "Linux":
        return [
            ("firefox",   os.path.join(h, ".mozilla", "firefox")),
            ("librewolf", os.path.join(h, ".librewolf")),
            ("waterfox",  os.path.join(h, ".waterfox")),
            ("zen",       os.path.join(h, ".zen")),
        ]
    if s == "Windows":
        appdata = os.environ.get("APPDATA") or os.path.join(h, "AppData", "Roaming")
        return [
            ("firefox",     os.path.join(appdata, "Mozilla", "Firefox", "Profiles")),
            ("firefox-dev", os.path.join(appdata, "Mozilla", "Firefox Developer Edition", "Profiles")),
            ("librewolf",   os.path.join(appdata, "LibreWolf", "Profiles")),
            ("waterfox",    os.path.join(appdata, "Waterfox", "Profiles")),
            ("zen",         os.path.join(appdata, "zen", "Profiles")),
        ]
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


def _npm_global_roots() -> list[tuple[str, str]]:
    """Global npm package directories. Per-package shape: <root>/<name>/.

    Scoped packages live under ``<root>/@<scope>/<name>/``. The walker
    handles both.
    """
    h = _home()
    s = platform.system()
    roots: list[tuple[str, str]] = []
    if s == "Darwin" or s == "Linux":
        roots.extend([
            ("npm-global",   "/usr/local/lib/node_modules"),
            ("npm-global",   "/opt/homebrew/lib/node_modules"),
            ("npm-global",   os.path.join(h, ".npm-global", "lib", "node_modules")),
            ("npm-global",   os.path.join(h, ".local", "lib", "node_modules")),
        ])
        # pnpm global store: ~/Library/pnpm/global/5/node_modules (mac)
        # or ~/.local/share/pnpm/global/5/node_modules (linux)
        if s == "Darwin":
            for major in ("5", "4", "3"):
                roots.append(("pnpm-global",
                              os.path.join(h, "Library", "pnpm", "global", major, "node_modules")))
        else:
            for major in ("5", "4", "3"):
                roots.append(("pnpm-global",
                              os.path.join(h, ".local", "share", "pnpm", "global", major, "node_modules")))
        # yarn global
        roots.append(("yarn-global",
                      os.path.join(h, ".config", "yarn", "global", "node_modules")))
    if s == "Windows":
        appdata = os.environ.get("APPDATA") or os.path.join(h, "AppData", "Roaming")
        roots.extend([
            ("npm-global", os.path.join(appdata, "npm", "node_modules")),
            ("pnpm-global", os.path.join(os.environ.get("LOCALAPPDATA", ""), "pnpm", "global", "5", "node_modules")),
        ])
    return roots


def _pypi_site_packages_roots() -> list[tuple[str, str]]:
    """Every ``site-packages`` directory we can find without invoking
    Python interpreters. Looks under common Homebrew / pyenv / asdf /
    venv-cache layouts on macOS + Linux; on Windows, the per-user
    install path.
    """
    h = _home()
    s = platform.system()
    roots: list[tuple[str, str]] = []

    def _add_if_under(label: str, base: str) -> None:
        if not os.path.isdir(base):
            return
        # Add the direct site-packages subdirs we find.
        for entry in os.listdir(base):
            full = os.path.join(base, entry)
            if not os.path.isdir(full):
                continue
            sp = os.path.join(full, "lib", entry, "site-packages")
            if os.path.isdir(sp):
                roots.append((label, sp))

    if s == "Darwin":
        # System / homebrew interpreters
        for hb in ("/opt/homebrew/lib", "/usr/local/lib"):
            if os.path.isdir(hb):
                for entry in sorted(os.listdir(hb)):
                    if entry.startswith("python3."):
                        sp = os.path.join(hb, entry, "site-packages")
                        if os.path.isdir(sp):
                            roots.append(("pypi-global", sp))
        # pyenv shims
        pyenv_base = os.path.join(h, ".pyenv", "versions")
        _add_if_under("pypi-pyenv", pyenv_base)
        # asdf shims (less common)
        asdf_base = os.path.join(h, ".asdf", "installs", "python")
        _add_if_under("pypi-asdf", asdf_base)
        # user site-packages
        for major_minor in ("3.14", "3.13", "3.12", "3.11", "3.10", "3.9"):
            sp = os.path.join(h, "Library", "Python", major_minor, "lib",
                              "python", "site-packages")
            if os.path.isdir(sp):
                roots.append(("pypi-user", sp))
    if s == "Linux":
        for base in ("/usr/lib", "/usr/local/lib"):
            if not os.path.isdir(base):
                continue
            for entry in sorted(os.listdir(base)):
                if entry.startswith("python3."):
                    sp = os.path.join(base, entry, "site-packages")
                    if os.path.isdir(sp):
                        roots.append(("pypi-global", sp))
                    sp = os.path.join(base, entry, "dist-packages")
                    if os.path.isdir(sp):
                        roots.append(("pypi-global", sp))
        pyenv_base = os.path.join(h, ".pyenv", "versions")
        _add_if_under("pypi-pyenv", pyenv_base)
        for major_minor in ("3.14", "3.13", "3.12", "3.11", "3.10", "3.9"):
            sp = os.path.join(h, ".local", "lib", major_minor.replace(".", "."),
                              "site-packages")
            if os.path.isdir(sp):
                roots.append(("pypi-user", sp))
    if s == "Windows":
        appdata = os.environ.get("APPDATA") or os.path.join(h, "AppData", "Roaming")
        for major_minor in ("Python314", "Python313", "Python312", "Python311", "Python310"):
            sp = os.path.join(appdata, major_minor, "site-packages")
            if os.path.isdir(sp):
                roots.append(("pypi-user", sp))
    return roots


def _walk_npm(surface: str, root: str) -> Iterable[Installation]:
    """List each top-level package under a global npm-style root.

    Both flat (``<root>/<name>/``) and scoped (``<root>/@<scope>/<name>/``)
    packages are yielded.
    """
    if not os.path.isdir(root):
        return
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return
    for entry in entries:
        full = os.path.join(root, entry)
        if not os.path.isdir(full):
            continue
        if entry.startswith("@"):
            # Scoped: list children of this scope dir.
            try:
                children = sorted(os.listdir(full))
            except OSError:
                continue
            for sub in children:
                pdir = os.path.join(full, sub)
                if not os.path.isdir(pdir):
                    continue
                yield from _yield_npm_pkg(surface, pdir, f"{entry}/{sub}")
        else:
            yield from _yield_npm_pkg(surface, full, entry)


def _yield_npm_pkg(surface: str, pkg_dir: str,
                   fallback_id: str) -> Iterable[Installation]:
    pkg_json = os.path.join(pkg_dir, "package.json")
    name, version = fallback_id, ""
    if os.path.isfile(pkg_json):
        try:
            with open(pkg_json, "rb") as f:
                m = json.loads(f.read().decode("utf-8", "replace"))
            if m.get("name"):
                name = str(m["name"])
            if m.get("version"):
                version = str(m["version"])
        except (OSError, json.JSONDecodeError):
            pass
    yield Installation(
        surface=surface,
        ext_id=name,
        version=version,
        path=pkg_dir,
        manifest_kind="package.json",
    )


def _walk_pypi(surface: str, site_packages: str) -> Iterable[Installation]:
    """List each ``<name>-<version>.dist-info/`` (or ``.egg-info/``) and
    yield an Installation pointing at the *installed package directory*
    referenced by the dist-info's ``RECORD`` or, as a fallback, the
    sibling directory named for the package.
    """
    if not os.path.isdir(site_packages):
        return
    try:
        entries = sorted(os.listdir(site_packages))
    except OSError:
        return
    for entry in entries:
        full = os.path.join(site_packages, entry)
        if not os.path.isdir(full):
            continue
        if entry.endswith(".dist-info") or entry.endswith(".egg-info"):
            # Parse "<name>-<version>" from the directory name.
            stem = entry[: entry.rfind(".")]
            if "-" in stem:
                name, version = stem.rsplit("-", 1)
            else:
                name, version = stem, ""
            yield Installation(
                surface=surface,
                ext_id=name,
                version=version,
                path=full,
                manifest_kind="dist-info",
            )


def _crates_registry_src_roots() -> list[tuple[str, str]]:
    """``~/.cargo/registry/src/index.crates.io-<hash>/`` — extracted
    crate sources for every dep ever resolved on this machine. The
    detector walks each ``<name>-<version>/`` underneath looking for
    ``build.rs``.
    """
    h = _home()
    base = os.path.join(h, ".cargo", "registry", "src")
    if not os.path.isdir(base):
        return []
    out: list[tuple[str, str]] = []
    try:
        for entry in sorted(os.listdir(base)):
            full = os.path.join(base, entry)
            if os.path.isdir(full) and entry.startswith("index.crates.io"):
                out.append(("crates-registry-src", full))
    except OSError:
        pass
    return out


def _ai_config_search_roots() -> list[str]:
    """Common developer-project parent directories under which we walk
    looking for AI-assistant config files. Limited depth (4 levels) and
    capped breadth so a Documents subtree with 10k folders doesn't make
    scan-host crawl forever.
    """
    h = _home()
    candidates = [
        os.path.join(h, "Projects"),
        os.path.join(h, "Documents", "Projects"),
        os.path.join(h, "code"),
        os.path.join(h, "src"),
        os.path.join(h, "repos"),
        os.path.join(h, "dev"),
        os.path.join(h, "workspace"),
        os.path.join(h, "git"),
        os.path.join(h, "github"),
    ]
    return [c for c in candidates if os.path.isdir(c)]


_AI_CONFIG_FILENAMES = frozenset({
    ".cursorrules", "claude.md", "agents.md",
    ".aider.conf.yml", ".aider.conf.json",
    ".copilot-instructions.md", ".windsurfrules",
    ".continue/config.json", ".codeium/instructions",
})

_AI_CONFIG_MAX_DEPTH = 4
_AI_CONFIG_MAX_FILES_PER_ROOT = 2000  # safety stop


def _walk_crates(surface: str, root: str) -> Iterable[Installation]:
    """List each ``<name>-<version>/`` under a crates registry root."""
    if not os.path.isdir(root):
        return
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return
    for entry in entries:
        full = os.path.join(root, entry)
        if not os.path.isdir(full):
            continue
        # Cargo names crates like ``<name>-<version>``; parse the version
        # from the trailing dot-separated digits.
        m = re.match(r"^(.+)-([0-9]+(?:\.[0-9]+)*(?:[+-][A-Za-z0-9.+-]+)?)$", entry)
        if m:
            name, version = m.group(1), m.group(2)
        else:
            name, version = entry, ""
        yield Installation(
            surface=surface,
            ext_id=name,
            version=version,
            path=full,
            manifest_kind="Cargo.toml",
        )


def _walk_ai_configs(root: str) -> Iterable[Installation]:
    """Yield one Installation per AI-config file found under ``root``,
    limited in depth and total file count to keep scan-host bounded.
    """
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        depth = dirpath[len(root):].count(os.sep)
        if depth > _AI_CONFIG_MAX_DEPTH:
            dirnames[:] = []
            continue
        # Don't descend into noisy parts that aren't dev projects.
        dirnames[:] = [
            d for d in dirnames
            if not d.startswith(".") or d in (".cursor", ".continue", ".codeium")
            if d not in ("node_modules", "venv", ".venv", "dist", "build", "target")
        ]
        for fname in filenames:
            lower = fname.lower()
            if lower not in _AI_CONFIG_FILENAMES:
                # Also accept .mdc files under a .cursor/rules directory.
                if not (lower.endswith(".mdc")
                        and os.path.basename(dirpath) == "rules"
                        and os.path.basename(os.path.dirname(dirpath)) == ".cursor"):
                    continue
            full = os.path.join(dirpath, fname)
            seen += 1
            if seen > _AI_CONFIG_MAX_FILES_PER_ROOT:
                return
            project = os.path.basename(os.path.dirname(full))
            yield Installation(
                surface="ai-config",
                ext_id=f"{project}/{fname}",
                version="",
                path=full,
                manifest_kind="ai-config",
            )


def _safari_legacy_root() -> Optional[str]:
    if platform.system() != "Darwin":
        return None
    return os.path.join(_home(), "Library", "Safari", "Extensions")


def _safari_appex_search_dirs() -> list[str]:
    if platform.system() != "Darwin":
        return []
    return ["/Applications", os.path.join(_home(), "Applications")]


def _walk_safari_legacy(root: str) -> Iterable[Installation]:
    """Legacy ``.safariextz`` archives. Deprecated since Safari 13 but may
    still be present from old installs."""
    if not os.path.isdir(root):
        return
    for entry in sorted(os.listdir(root)):
        if not entry.endswith(".safariextz"):
            continue
        yield Installation(
            surface="safari-legacy",
            ext_id=entry[: -len(".safariextz")],
            version="",
            path=os.path.join(root, entry),
            manifest_kind="unknown",
        )


def _walk_safari_webext(search_dirs: list[str]) -> Iterable[Installation]:
    """Modern Safari Web Extensions live as ``.appex`` bundles inside a
    containing ``.app``. They carry a real ``manifest.json`` so the
    existing MV3 browser detectors apply directly.
    """
    for app_dir in search_dirs:
        if not os.path.isdir(app_dir):
            continue
        for app in sorted(os.listdir(app_dir)):
            if not app.endswith(".app"):
                continue
            plugins = os.path.join(app_dir, app, "Contents", "PlugIns")
            if not os.path.isdir(plugins):
                continue
            try:
                appex_entries = sorted(os.listdir(plugins))
            except PermissionError:
                continue
            for appex in appex_entries:
                if not appex.endswith(".appex"):
                    continue
                resources = os.path.join(plugins, appex, "Contents", "Resources")
                manifest = os.path.join(resources, "manifest.json")
                if not os.path.isfile(manifest):
                    continue
                version = ""
                try:
                    with open(manifest, "rb") as f:
                        m = json.loads(f.read().decode("utf-8", "replace"))
                    if m.get("version"):
                        version = str(m["version"])
                except (OSError, json.JSONDecodeError):
                    pass
                yield Installation(
                    surface="safari",
                    ext_id=f"{app[:-4]}/{appex[:-len('.appex')]}",
                    version=version,
                    path=resources,
                    manifest_kind="manifest.json",
                )


def _walk_firefox(surface: str, profiles_root: str) -> Iterable[Installation]:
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
                surface=f"{surface}:{profile}",
                ext_id=ext_id,
                version="",
                path=full,
                manifest_kind="manifest.json",
            )


# --- public API ----------------------------------------------------------

def probe_all() -> list[SurfaceProbe]:
    """Walk every well-known root and report what was found.

    Unlike ``enumerate_all``, this returns one ``SurfaceProbe`` per
    well-known location — even when the directory is absent — so callers
    can show users which surfaces were checked, not only which yielded
    installs.
    """
    out: list[SurfaceProbe] = []
    for surface, root in _ide_roots():
        exists = os.path.isdir(root)
        installs = tuple(_walk_ide(surface, root)) if exists else ()
        out.append(SurfaceProbe(surface, "ide", root, exists, installs))
    for surface, root in _chromium_profile_roots():
        exists = os.path.isdir(root)
        installs = tuple(_walk_chromium(surface, root)) if exists else ()
        out.append(SurfaceProbe(surface, "chromium", root, exists, installs))
    for surface, root in _firefox_profile_roots():
        exists = os.path.isdir(root)
        installs = tuple(_walk_firefox(surface, root)) if exists else ()
        out.append(SurfaceProbe(surface, "firefox", root, exists, installs))

    # Safari (macOS only). Two discovery paths — legacy archives and
    # modern Web Extensions packaged inside containing .app bundles.
    safari_legacy = _safari_legacy_root()
    if safari_legacy is not None:
        exists = os.path.isdir(safari_legacy)
        installs = tuple(_walk_safari_legacy(safari_legacy)) if exists else ()
        out.append(SurfaceProbe("safari-legacy", "safari", safari_legacy,
                                exists, installs))
    appex_dirs = _safari_appex_search_dirs()
    if appex_dirs:
        # Treat the surface as "present" when at least one search dir exists.
        present_dirs = [d for d in appex_dirs if os.path.isdir(d)]
        installs = tuple(_walk_safari_webext(present_dirs))
        out.append(SurfaceProbe(
            "safari", "safari",
            ", ".join(appex_dirs) + "  (Contents/PlugIns/*.appex)",
            bool(present_dirs), installs,
        ))

    # Global npm-family package installs (per-package directories).
    for surface, root in _npm_global_roots():
        exists = os.path.isdir(root)
        installs = tuple(_walk_npm(surface, root)) if exists else ()
        out.append(SurfaceProbe(surface, "npm", root, exists, installs))

    # PyPI site-packages directories (one probe per discovered interpreter).
    for surface, root in _pypi_site_packages_roots():
        exists = os.path.isdir(root)
        installs = tuple(_walk_pypi(surface, root)) if exists else ()
        out.append(SurfaceProbe(surface, "pypi", root, exists, installs))

    # Crates.io registry source cache (one probe per index-host root).
    for surface, root in _crates_registry_src_roots():
        exists = os.path.isdir(root)
        installs = tuple(_walk_crates(surface, root)) if exists else ()
        out.append(SurfaceProbe(surface, "crates", root, exists, installs))

    # AI-assistant config files under common dev-project parent dirs.
    # Each search root becomes one probe; installations are individual
    # config files (.cursorrules / CLAUDE.md / AGENTS.md / etc.).
    for root in _ai_config_search_roots():
        installs = tuple(_walk_ai_configs(root))
        out.append(SurfaceProbe(
            "ai-config", "ai-config", root, True, installs,
        ))

    return out


def enumerate_all() -> list[Installation]:
    out: list[Installation] = []
    for p in probe_all():
        out.extend(p.installations)
    return out


def enumerate_surface(surface_prefix: str) -> list[Installation]:
    return [i for i in enumerate_all()
            if i.surface == surface_prefix or i.surface.startswith(f"{surface_prefix}:")]
